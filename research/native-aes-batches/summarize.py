#!/usr/bin/env python3
"""Summarize complete aggregate benchmark records without reading raw values."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path


KEYS = ("scope", "async_api", "scalar", "strict", "rows", "size", "workers", "chunk")
METRICS = (
    "wall_p50_s",
    "wall_p95_s",
    "rows_per_s",
    "cpu_p50_s",
    "peak_rss_kib",
    "heartbeat_p95_ms_median",
    "heartbeat_max_ms",
    "heartbeat_samples",
)


def load(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    if rows[0]["event"] != "start" or rows[-1]["event"] != "complete":
        raise ValueError(f"Incomplete record: {path.name}")
    if any(row["event"] != "case" for row in rows[1:-1]):
        raise ValueError("Unexpected aggregate record")
    return rows[0], rows[1:-1]


def ms(record, direction, metric="wall_p50_s"):
    return record["summary"][direction][metric] * 1000


def identity(row):
    return tuple(row[k] for k in KEYS)


def collect(paths):
    groups = {}
    for path in paths:
        start, cases = load(path)
        for row in cases:
            if row["repeats"] != start["repeats"] or any(
                len(row["measurements"][d]) != row["repeats"] for d in ("encrypt", "decrypt")
            ):
                raise ValueError("Unexpected repetition count")
            mode = row["mode"]
            group = groups.setdefault(identity(row), {})
            if mode in group:
                raise ValueError("Duplicate case identity")
            group[mode] = row
    for key, group in groups.items():
        wanted = {"python", "native"} if key[0] == "kernel" else {"current", "python", "native"}
        if set(group) != wanted:
            raise ValueError("Missing comparison mode")
        if (
            len(
                {
                    (v["fixture_sha256"], v["plaintext_bytes"], v["inner_loops"])
                    for v in group.values()
                }
            )
            != 1
        ):
            raise ValueError("Compared fixtures differ")
    return groups


def faster(group, direction):
    return min(
        (v for name, v in group.items() if name != "native"),
        key=lambda v: v["summary"][direction]["wall_p50_s"],
    )


def report(groups, paths, output, csv_output):
    groups_sorted = sorted(groups.items())
    if len(groups) != 55 or sum(map(len, groups.values())) != 162:
        raise ValueError("Full preregistered matrix is incomplete.")
    with csv_output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            lineterminator="\n",
            fieldnames=[
                *KEYS,
                "mode",
                "direction",
                "fixture_sha256",
                "plaintext_bytes",
                "repeats",
                "inner_loops",
                *METRICS,
            ],
        )
        writer.writeheader()
        for _, group in groups_sorted:
            for mode, row in sorted(group.items()):
                for d in ("encrypt", "decrypt"):
                    writer.writerow(
                        {
                            **{
                                k: row[k]
                                for k in (
                                    *KEYS,
                                    "fixture_sha256",
                                    "plaintext_bytes",
                                    "repeats",
                                    "inner_loops",
                                )
                            },
                            "mode": mode,
                            "direction": d,
                            **row["summary"][d],
                        }
                    )

    def select(scope, async_api, rows, size, workers=1, strict=True, scalar=False):
        found = [
            g
            for k, g in groups_sorted
            if k[:7] == (scope, async_api, scalar, strict, rows, size, workers)
        ]
        if len(found) != 1:
            raise ValueError("Comparison group missing or ambiguous")
        return found[0]

    gate = []
    lines = [
        "# Measured results",
        "",
        "All workload times below are wall-clock medians in milliseconds. Speedup ratios are baseline time divided by native time (greater than 1 is faster). The full repeated values, p95, CPU, RSS and async heartbeat are in the aggregate JSONL and [flat comparison table](results/summary.csv). See the [method and preregistered criterion](README.md).",
        "",
        "## Primary gate: actual strict DCF envelopes",
        "",
        "| Value size | Operation | Current | Optimized Python | Native | Native / faster Python | Gate ≥1.25× |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for size in (64, 256):
        g = select("envelope", False, 10000, size)
        for d in ("encrypt", "decrypt"):
            ratio = ms(faster(g, d), d) / ms(g["native"], d)
            gate.append(ratio >= 1.25)
            lines.append(
                f"| {size} B | {d} | {ms(g['current'], d):.3f} | {ms(g['python'], d):.3f} | {ms(g['native'], d):.3f} | {ratio:.3f}× | {'Pass' if ratio >= 1.25 else 'Fail'} |"
            )
    lines += [
        "",
        f"**Decision: {'primary threshold met; further gates still required' if all(gate) else 'primary threshold fails. Do not integrate a runtime Rust backend from this research.'}**",
        "",
        "| Value size | Mode | Encrypt p95 ms | Decrypt p95 ms | Encrypt CPU p50 ms | Decrypt CPU p50 ms | Peak RSS KiB |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for size in (64, 256):
        g = select("envelope", False, 10000, size)
        for mode in ("current", "python", "native"):
            r = g[mode]
            lines.append(
                f"| {size} B | {mode} | {ms(r, 'encrypt', 'wall_p95_s'):.3f} | {ms(r, 'decrypt', 'wall_p95_s'):.3f} | {ms(r, 'encrypt', 'cpu_p50_s'):.3f} | {ms(r, 'decrypt', 'cpu_p50_s'):.3f} | {max(r['summary'][d]['peak_rss_kib'] for d in ('encrypt', 'decrypt')):,} |"
            )
    lines += [
        "",
        "## Representative remaining cases",
        "",
        "These are distinct scenarios, not substitutes for the primary gate. Raw and kernel results do not include DCF authenticated envelope framing.",
        "",
        "| Scope | Values × size | API / callers | Operation | Current | Optimized Python | Native | Native / faster baseline |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    picks = [
        ("raw", False, 10000, 64, 1),
        ("raw", False, 10000, 256, 1),
        ("kernel", False, 10000, 64, 1),
        ("kernel", False, 10000, 256, 1),
        ("kernel", False, 10000, 4096, 1),
        ("raw", False, 100000, 64, 1),
        ("envelope", False, 100000, 64, 1),
        ("raw", False, 10000, 4096, 1),
        ("envelope", False, 10000, 4096, 1),
        ("envelope", True, 10000, 256, 1),
        ("envelope", True, 10000, 256, 4),
        ("envelope", False, 10000, 256, 4),
    ]
    for scope, async_api, n, size, workers in picks:
        g = select(scope, async_api, n, size, workers)
        for d in ("encrypt", "decrypt"):
            ratio = ms(faster(g, d), d) / ms(g["native"], d)
            current = f"{ms(g['current'], d):.3f}" if "current" in g else "—"
            lines.append(
                f"| {scope} | {n:,} × {size} B | {'async' if async_api else 'sync'} / {workers} | {d} | {current} | {ms(g['python'], d):.3f} | {ms(g['native'], d):.3f} | {ratio:.3f}× |"
            )
    small = []
    memory = []
    loop = []
    for key, g in groups_sorted:
        scope, async_api, scalar, strict, n, size, workers, chunk = key
        for d in ("encrypt", "decrypt"):
            reference = faster(g, d)["summary"][d]
            native = g["native"]["summary"][d]
            label = f"{scope}, {'async' if async_api else 'sync'}, {'scalar' if scalar else 'batch'}, n={n}, size={size}, callers={workers}, {d}"
            if n <= 100 and scope != "kernel":
                margin = reference["wall_p95_s"] * 1.10 + 0.0001
                small.append(
                    (native["wall_p95_s"] <= margin, (native["wall_p95_s"] - margin) * 1000, label)
                )
            limit = reference["peak_rss_kib"] + max(8192, reference["peak_rss_kib"] * 0.20)
            memory.append((native["peak_rss_kib"] <= limit, native["peak_rss_kib"] - limit, label))
            if async_api:
                delta = native["heartbeat_p95_ms_median"] - reference["heartbeat_p95_ms_median"]
                loop.append((delta <= 5, delta, label))
    lines += [
        "",
        "## Secondary gates and event-loop responsiveness",
        "",
        "Each direction compares against the mode with the faster median for that scenario, including the corresponding p95, memory and heartbeat. These are sample-based checks, not engineering guarantees. Kernel rows are included in RSS only.",
        "",
        "| Gate | Satisfying comparisons | Largest excess over allowed margin |",
        "| --- | ---: | --- |",
    ]
    for label, comparisons, unit, limit in (
        ("Small/single p95", small, "ms", 0),
        ("Process peak RSS", memory, "KiB", 0),
        ("Async heartbeat p95 gap", loop, "ms", 5),
    ):
        worst = max(comparisons, key=lambda x: x[1])
        excess = max(0, worst[1] - limit)
        lines.append(
            f"| {label} | {sum(ok for ok, _, _ in comparisons)}/{len(comparisons)} | {excess:.3f} {unit} ({worst[2]}) |"
        )
    lines += [
        "",
        "| Actual envelope async n=10,000 × 256 B | Mode | Encrypt heartbeat median p95 ms | Decrypt heartbeat median p95 ms |",
        "| --- | --- | ---: | ---: |",
    ]
    for workers in (1, 4):
        group = select("envelope", True, 10000, 256, workers)
        for mode in ("current", "python", "native"):
            r = group[mode]
            lines.append(
                f"| {workers} caller(s) | {mode} | {r['summary']['encrypt']['heartbeat_p95_ms_median']:.3f} | {r['summary']['decrypt']['heartbeat_p95_ms_median']:.3f} |"
            )
    lines += [
        "",
        "## Interpretation",
        "",
        "The optimized Python comparator already removes repeated dispatch and batches OS RNG requests; its speedup against current DCF is not a Rust-specific gain. The primary Rust increment must beat that comparator. A separate Python-batching proposal may be worth validating, but this experiment does not implement it or change field/maintenance behavior. Large raw and concurrent cases cannot overturn the primary decision. No actual PostgreSQL ORM, migration, Vault, or production workload was measured here; no database or application latency claim follows from these numbers.",
        "",
        "The secondary small/single latency gate also fails in this sample; the memory and heartbeat bounds are met. Some 4 KiB and async workloads are slower than optimized Python, so the 100,000-value result does not justify unconditional native adoption. The measurements are a single controlled Linux host with cloud variability, not a general performance guarantee. Seven repeats give a coarse p95; raw samples are retained. Across modes/scenarios, independent random keys and nonces yield different ciphertext while logical inputs and lengths/order are controlled and both directions are checked.",
        "",
        f"Comparison groups: {len(groups)}; process cases: {sum(map(len, groups.values()))}. Aggregate provenance:",
        "",
    ]
    for path in paths:
        lines.append(f"- `{path.name}` SHA256 `{hashlib.sha256(path.read_bytes()).hexdigest()}`.")
    output.write_text("\n".join(lines) + "\n")
    print(
        f"Validated {len(groups)} comparison groups; primary gate {'PASS' if all(gate) else 'FAIL'}; secondary passing counts: small {sum(x[0] for x in small)}/{len(small)}, RSS {sum(x[0] for x in memory)}/{len(memory)}, loop {sum(x[0] for x in loop)}/{len(loop)}"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", type=Path, required=True)
    parser.add_argument("--remaining", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--csv", type=Path, required=True)
    args = parser.parse_args()
    paths = [args.primary, args.remaining]
    report(collect(paths), paths, args.output, args.csv)
