#!/usr/bin/env python3
"""Run isolated native AES batch research against an installed DCF wheel.

Each mode/scenario runs in a fresh process. Synthetic data only. No DB, Vault,
user data, secret artifacts, or runtime package edits. See README for the gate.
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import random
import resource
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Permit only the research adapter directory under -I; DCF must be installed.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from django.conf import settings
from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    KeyringSnapshot,
    RouteIdentity,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bench_modes import admit, comparison_mode, native_kernel, python_kernel


def percentile(values, p):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * p) - 1)] if ordered else None


def fixture(rows, size):
    rng = random.Random(42)
    values = []
    for i in range(rows):
        if i and i % 11 == 0:
            values.append(values[-1])
        elif i and i % 17 == 0:
            values.append(b"")
        else:
            values.append(rng.randbytes(size))
    return values


def digest(values):
    h = hashlib.sha256()
    for value in values:
        h.update(len(value).to_bytes(8, "big"))
        h.update(value)
    return h.hexdigest()


def backend(scope, key, old_key, chunk, *, old=False):
    active = AESGCMBackend(key)
    if scope == "raw":
        return BackendRegistry({"local": active}, default="local")
    routes = {
        RouteIdentity(EnvelopeSuite.AES_256_GCM, "research", 1): "old",
        RouteIdentity(EnvelopeSuite.AES_256_GCM, "research", 2): "active",
    }
    return EnvelopeBackend(
        keyring=KeyringSnapshot(active=list(routes)[0 if old else 1], routes=routes),
        backends={"old": AESGCMBackend(old_key), "active": active},
        policy_id="research",
        purpose="field.value",
        limits=EnvelopeLimits(max_batch_items=chunk),
    )


def chunks(values, chunk):
    return [tuple(values[start : start + chunk]) for start in range(0, len(values), chunk)]


def partitions(groups, workers):
    width = math.ceil(len(groups) / workers)
    return [groups[i : i + width] for i in range(0, len(groups), width)]


def flatten(parts):
    return [item for part in parts for item in part]


def case(args):
    # The explicitly opted-in policy is fixed before creating backend objects.
    settings.configure(DCF_FORCE_NIST_PQC_GUIDANCE=args.strict)
    import django_cryptic_fields

    if "site-packages" not in str(Path(django_cryptic_fields.__file__).resolve()):
        raise RuntimeError("Run against an installed DCF wheel, not source import.")
    values = fixture(args.rows, args.size)
    expected = digest(values)
    key, old_key = os.urandom(32), os.urandom(32)
    # Generate independent current-format read fixtures before patching, outside
    # timing. Full envelope reads include two actual historical route bindings.
    if args.scope == "kernel":
        reference = AESGCMBackend(key)
        tokens = [reference.encrypt(v) for v in values]
    else:
        reference = backend(args.scope, key, old_key, args.chunk)
        old = backend(args.scope, key, old_key, args.chunk, old=True)
        tokens = [
            (old if args.scope == "envelope" and i % 5 == 0 else reference).encrypt(v)
            for i, v in enumerate(values)
        ]
    inputs = {"encrypt": chunks(values, args.chunk), "decrypt": chunks(tokens, args.chunk)}
    grouped = {k: partitions(v, args.workers) for k, v in inputs.items()}
    # Stabilize tiny calls; report per workload normalized by actual repeat count.
    loops = 100 if args.rows == 1 else 8 if args.rows == 100 else 1
    with comparison_mode(args.mode):
        if args.scope == "kernel":
            if args.mode == "native":
                from dcf_native_aes_research import NativeAes

                cipher = NativeAes(key)

                def operation(group, encrypt):
                    return native_kernel(cipher, admit(group, encrypt=encrypt), encrypt=encrypt)
            elif args.mode == "python":
                cipher = AESGCM(key)

                def operation(group, encrypt):
                    return python_kernel(cipher, admit(group, encrypt=encrypt), encrypt=encrypt)
            else:
                raise ValueError("Kernel comparison isolates optimized providers only.")
        else:
            target = backend(args.scope, key, old_key, args.chunk)
            if args.scalar:

                def operation(group, encrypt):
                    method = target.encrypt if encrypt else target.decrypt
                    return [method(item) for item in group]
            else:

                def operation(group, encrypt):
                    return target.encrypt_many(group) if encrypt else target.decrypt_many(group)

        def sync_worker(part, encrypt):
            return flatten(operation(group, encrypt) for group in part)

        async def async_worker(part, encrypt):
            out = []
            for group in part:
                if args.scope == "kernel":
                    result = await asyncio.to_thread(operation, group, encrypt)
                elif args.scalar:
                    method = target.aencrypt if encrypt else target.adecrypt
                    result = [await method(item) for item in group]
                else:
                    method = target.aencrypt_many if encrypt else target.adecrypt_many
                    result = await method(group)
                out.extend(result)
            return out

        def check(direction, result):
            if direction == "decrypt":
                if result != values:
                    raise RuntimeError("Decryption round trip failed.")
            elif len(result) != len(values) or any(
                reference.decrypt(token) != value
                for token, value in zip(result, values, strict=True)
            ):
                raise RuntimeError("Current reader rejected encryption result.")

        def run_sync():
            results = {k: [] for k in grouped}
            with ThreadPoolExecutor(max_workers=args.workers) as executor:

                def invoke(direction):
                    enc = direction == "encrypt"
                    parts = grouped[direction]
                    if len(parts) == 1:
                        return sync_worker(parts[0], enc)
                    return flatten(executor.map(lambda part: sync_worker(part, enc), parts))

                for d in grouped:
                    check(d, invoke(d))
                gc.collect()
                before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                for repeat in range(args.repeats):
                    for d in ("encrypt", "decrypt") if repeat % 2 == 0 else ("decrypt", "encrypt"):
                        start = time.perf_counter_ns()
                        cpu_start = time.process_time_ns()
                        for _ in range(loops):
                            result = invoke(d)
                        wall = (time.perf_counter_ns() - start) / 1e9 / loops
                        cpu = (time.process_time_ns() - cpu_start) / 1e9 / loops
                        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                        check(d, result)
                        results[d].append({"wall_s": wall, "cpu_s": cpu, "peak_rss_kib": peak})
                        del result
                return results, before

        async def run_async():
            results = {k: [] for k in grouped}
            loop = asyncio.get_running_loop()
            loop.set_default_executor(ThreadPoolExecutor(max_workers=args.workers))

            async def invoke(direction):
                return flatten(
                    await asyncio.gather(
                        *(async_worker(part, direction == "encrypt") for part in grouped[direction])
                    )
                )

            for d in grouped:
                check(d, await invoke(d))
            gc.collect()
            before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            for repeat in range(args.repeats):
                for d in ("encrypt", "decrypt") if repeat % 2 == 0 else ("decrypt", "encrypt"):
                    gaps = []
                    stop = False

                    async def heartbeat():
                        expected = time.perf_counter()
                        while not stop:
                            await asyncio.sleep(0.001)
                            now = time.perf_counter()
                            gaps.append(max(0.0, now - expected - 0.001) * 1000.0)
                            expected = now

                    beat = asyncio.create_task(heartbeat())
                    await asyncio.sleep(0)
                    start = time.perf_counter_ns()
                    cpu_start = time.process_time_ns()
                    for _ in range(loops):
                        result = await invoke(d)
                    wall = (time.perf_counter_ns() - start) / 1e9 / loops
                    cpu = (time.process_time_ns() - cpu_start) / 1e9 / loops
                    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                    stop = True
                    await beat
                    check(d, result)
                    results[d].append(
                        {
                            "wall_s": wall,
                            "cpu_s": cpu,
                            "peak_rss_kib": peak,
                            "heartbeat_samples": len(gaps),
                            "heartbeat_p95_ms": percentile(gaps, 0.95),
                            "heartbeat_max_ms": max(gaps, default=0.0),
                        }
                    )
                    del result
            return results, before

        measurements, before = asyncio.run(run_async()) if args.async_api else run_sync()
    output = {
        "mode": args.mode,
        "scope": args.scope,
        "async_api": args.async_api,
        "scalar": args.scalar,
        "strict": args.strict,
        "rows": args.rows,
        "size": args.size,
        "chunk": args.chunk,
        "workers": args.workers,
        "repeats": args.repeats,
        "inner_loops": loops,
        "fixture_sha256": expected,
        "plaintext_bytes": sum(map(len, values)),
        "pre_run_peak_rss_kib": before,
        "measurements": measurements,
    }
    output["summary"] = {}
    for d, samples in measurements.items():
        p50 = statistics.median(s["wall_s"] for s in samples)
        item = {
            "wall_p50_s": p50,
            "wall_p95_s": percentile([s["wall_s"] for s in samples], 0.95),
            "rows_per_s": args.rows / p50,
            "cpu_p50_s": statistics.median(s["cpu_s"] for s in samples),
            "peak_rss_kib": max(s["peak_rss_kib"] for s in samples),
        }
        if args.async_api:
            item["heartbeat_p95_ms_median"] = statistics.median(
                s["heartbeat_p95_ms"] for s in samples
            )
            item["heartbeat_max_ms"] = max(s["heartbeat_max_ms"] for s in samples)
            item["heartbeat_samples"] = sum(s["heartbeat_samples"] for s in samples)
        output["summary"][d] = item
    return output


def scenarios(suite):
    primary = [("envelope", False, False, True, 10000, size, 1) for size in (64, 256)]
    if suite == "primary":
        return primary
    all_cases = []
    for scope in ("raw", "envelope"):
        for size in (64, 256):
            for rows in (1, 100, 1000, 10000):
                for async_api in (False, True):
                    all_cases.append((scope, async_api, False, True, rows, size, 1))
        # Large values, larger aggregate with bounded chunks, and concurrency.
        for rows, size in ((1000, 4096), (10000, 4096), (100000, 64)):
            all_cases.append((scope, False, False, True, rows, size, 1))
        for size in (64, 256):
            for async_api in (False, True):
                all_cases.append((scope, async_api, False, True, 10000, size, 4))
        for async_api in (False, True):
            all_cases.append((scope, async_api, True, True, 1, 64, 1))
        all_cases.append((scope, False, False, False, 10000, 256, 1))
    for size in (64, 256, 4096):
        all_cases.append(("kernel", False, False, True, 10000, size, 1))
    if suite == "remaining":
        return [x for x in all_cases if x not in primary]
    return all_cases


def supervisor(args):
    # Do not publish private host names, paths, or any secret values.
    meta = {
        "event": "start",
        "suite": args.suite,
        "python": platform.python_version(),
        "platform": platform.system() + "/" + platform.machine(),
        "cpu_affinity": len(os.sched_getaffinity(0)),
        "dependencies": {
            n: importlib.metadata.version(n)
            for n in (
                "django-cryptic-fields",
                "django",
                "cryptography",
                "dcf-native-aes-research",
                "maturin",
            )
        },
        "repeats": args.repeats,
        "chunk": args.chunk,
        "seed": "Random(42), bytes with deliberate duplicates/empty; fresh OS keys/nonces per process",
    }
    with args.output.open("x", encoding="utf-8", buffering=1) as stream:

        def log(row):
            stream.write(json.dumps(row, sort_keys=True) + "\n")

        log(meta)
        for number, (scope, async_api, scalar, strict, rows, size, workers) in enumerate(
            scenarios(args.suite)
        ):
            modes = ["python", "native"] if scope == "kernel" else ["current", "python", "native"]
            offset = number % len(modes)
            modes = modes[offset:] + modes[:offset]
            for mode in modes:
                command = [
                    sys.executable,
                    "-I",
                    str(Path(__file__).resolve()),
                    "case",
                    "--mode",
                    mode,
                    "--scope",
                    scope,
                    "--rows",
                    str(rows),
                    "--size",
                    str(size),
                    "--workers",
                    str(workers),
                    "--chunk",
                    str(args.chunk),
                    "--repeats",
                    str(args.repeats),
                ]
                if async_api:
                    command.append("--async-api")
                if scalar:
                    command.append("--scalar")
                if strict:
                    command.append("--strict")
                result = subprocess.run(
                    command, capture_output=True, text=True, check=True, timeout=300
                )
                row = json.loads(result.stdout)
                log({"event": "case", **row})
                print(
                    f"{scope} {'async' if async_api else 'sync'} n={rows} size={size} threads={workers} {mode}: {row['summary']['encrypt']['wall_p50_s']:.6f}s encrypt, {row['summary']['decrypt']['wall_p50_s']:.6f}s decrypt",
                    flush=True,
                )
        log({"event": "complete"})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="command", required=True)
    c = subs.add_parser("case")
    c.add_argument("--mode", choices=("current", "python", "native"), required=True)
    c.add_argument("--scope", choices=("raw", "envelope", "kernel"), required=True)
    c.add_argument("--rows", type=int, required=True)
    c.add_argument("--size", type=int, required=True)
    c.add_argument("--workers", type=int, choices=(1, 4), default=1)
    c.add_argument("--chunk", type=int, default=128, choices=(128, 256, 1024))
    c.add_argument("--repeats", type=int, default=7)
    c.add_argument("--async-api", action="store_true")
    c.add_argument("--scalar", action="store_true")
    c.add_argument("--strict", action="store_true")
    s = subs.add_parser("suite")
    s.add_argument("--suite", choices=("primary", "remaining", "full"), default="full")
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--chunk", type=int, default=128, choices=(128, 256, 1024))
    s.add_argument("--repeats", type=int, default=7)
    opt = p.parse_args()
    if opt.repeats < 5:
        p.error("At least five measured repeats required.")
    if opt.command == "case":
        if (
            not (1 <= opt.rows <= 100000 and 1 <= opt.size <= 4096)
            or opt.rows * opt.size > 64 * 1024 * 1024
        ):
            p.error("Research fixture must be explicitly bounded.")
        print(json.dumps(case(opt), sort_keys=True))
    else:
        supervisor(opt)
