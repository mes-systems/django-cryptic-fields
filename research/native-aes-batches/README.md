# Native AES batch experiment

**Research only.** This directory is a separate, unpublished Python extension
and benchmark harness. The base `django-cryptic-fields` package does not import,
install, select, or depend on it. Do not copy the benchmark's temporary class
patch into an application or production worker. No runtime, Django field,
maintenance engine, CI, or database changes are part of this experiment.

## Decision criterion (declared before measurement)

The primary workload is 10,000 logical values of 64 or 256 bytes (with deliberate
empty values and repeats), using actual installed `EnvelopeBackend` with a
configured active AES-256-GCM route and a retained older AES read route. Calls
use bounded 128-item groups, not a single 10,000-item envelope call. DCF envelope
admission currently limits any individual call to at most 1024 items and
independent byte budgets.

For adoption, native must deliver at least **1.25× median end-to-end throughput
for both encryption and decryption in both representative 10,000-value
profiles**, compared with the faster of current DCF and the optimized Python
batch comparator. A raw-only speedup is insufficient. Secondary gates: small
and single-operation p95 may not regress more than 10% plus 0.1 ms measurement
tolerance; peak process RSS may not exceed its baseline by `max(8 MiB, 20%)`;
async heartbeat p95 gap may not rise more than 5 ms. All validation, wire,
policy, error/cancellation and storage guarantees must be retained. No production
integration if the primary or correctness gate fails. See the unchanged
[premeasurement receipt](results/predeclared-gate.txt) and
[measurements and decision](RESULTS.md).

## What the three modes compare

| Mode | Work actually measured |
| --- | --- |
| `current` | Installed DCF defaults, its existing scalar AES backend and registry/envelope batch paths. |
| `python` | The same DCF registry/envelope, with a research-only optimized Python batch pair. It uses the existing PyCA `AESGCM` object, one OS RNG API call for the bounded nonce buffer, the same AAD and one worker dispatch per async group. PyCA's cryptographic primitive is already native; this is not a pure Python cipher. |
| `native` | The same DCF registry/envelope and checked batch adapter, with a separately built PyO3/RustCrypto AES-GCM batch kernel. Scalar operations retain the existing PyCA implementation in this comparator. The underlying provider uses one OS RNG API call per nonce buffer and one Python/Rust transition per bounded group. |

Only the benchmark/test interpreter temporarily adds method pairs to the exact
installed built-in AES backend class through a scoped context manager. This
keeps the existing registry, keyring, route selection, header/framing, budgets,
error remapping, authentication and inner context checks on the measured path.
Configuration is fixed for the benchmark and checked before/after each optimized
group; strict policy is on for representative profiles, with relaxed controls.
No unknown error, invalid native result or provider refusal repairs itself by
calling another backend. Benchmarks reverse the temporary patch on exit; each
mode/scenario runs in a fresh interpreter.

`raw` measures `BackendRegistry` with native ciphertext; `envelope` measures the
actual `EnvelopeBackend` with two trusted route bindings. `kernel` isolates the
checked PyCA loop and native FFI without DCF's registry/framing. The optimized
Python kernel is a lower-bound comparator; the native kernel additionally
validates its result shape/length at the FFI boundary. The registry/envelope
comparisons apply equivalent checks to both. Kernel measurements are not evidence
for ORM, a full envelope, or database migration speed.

The Rust extension uses the established [RustCrypto AES-GCM implementation](https://docs.rs/aes-gcm/0.11.1/aes_gcm/)
with the library's original AES-256-GCM format (`12-byte random nonce ||
ciphertext || 16-byte tag`) and the exact fixed DCF associated-data string.
The upstream project reports an independent historical security audit; this
is not an audit or certification of the pinned dependency tree or this experiment.
Random bytes come from [`getrandom::fill`](https://docs.rs/getrandom/0.3.4/getrandom/fn.fill.html),
not a predictable or caller-supplied nonce source. The existing [per-key AES-GCM
usage budget](../../docs/bytes-api.md#local-aes-256-gcm) still applies; the
prototype does not track it. [PyO3 `Python::detach`](https://pyo3.rs/v0.29.3/parallelism.html)
allows other Python threads to execute during the native kernel. No Rust thread
pool or bespoke cryptographic primitive is introduced.

## Reproduce on a disposable Linux host

The measured configuration is GIL-enabled CPython 3.15.3 on Linux x86-64,
Rust 1.101.0, PyO3 0.29.3, RustCrypto AES-GCM 0.11.1, PyCA cryptography 51.0.1,
Django 6.1.4 and maturin 1.17.3. Only this wheel/platform combination is qualified
by the research; the extension is not a portable release or a supported DCF extra.
Use your normal shared `uv` cache and a disposable virtual environment. From
this research directory in the matching DCF source checkout:

```shell
BENCH_ROOT=$(mktemp -d)
uv venv --python 3.15.3 "$BENCH_ROOT/env"
PY="$BENCH_ROOT/env/bin/python"
uv pip install --python "$PY" -r requirements.txt
uv build --wheel --no-build-isolation --python "$PY" --out-dir "$BENCH_ROOT/wheels" ../..
uv pip install --python "$PY" --no-deps "$BENCH_ROOT/wheels/"django_cryptic_fields-*.whl
```

The base wheel build deliberately uses the pinned build environment above, not
an isolated floating setuptools resolver. The pinned rebuild was checked
against the original measured base wheel: all 59 package files match byte for
byte, although the wheel archive hashes differ. See [verification](results/verification.json).

Install the official Rust toolchain with rustup if not available, without
changing your default toolchain. Build and install the isolated native wheel:

```shell
rustup toolchain install 1.101.0 --profile minimal
export RUSTUP_TOOLCHAIN=1.101.0
export CARGO_TARGET_DIR="$BENCH_ROOT/cargo-target"
"$BENCH_ROOT/env/bin/maturin" build --release --locked --interpreter "$PY" \
  --compatibility linux --out "$BENCH_ROOT/native-wheels"
uv pip install --python "$PY" --no-deps "$BENCH_ROOT/native-wheels/"*.whl
uv pip check --python "$PY"
"$PY" -I test_research.py
```

Use a quiet host, a fixed CPU set with at least four available CPUs, and no
parallel timed workload. If `0-3` is not available, substitute the same four
permitted CPUs for all modes. The two suites reproduce the recorded primary
gate and remaining matrix. Each output file must be new:

```shell
taskset -c 0-3 "$PY" -I benchmark.py suite --suite primary --output "$BENCH_ROOT/primary.jsonl"
taskset -c 0-3 "$PY" -I benchmark.py suite --suite remaining --output "$BENCH_ROOT/remaining.jsonl"
```

A single reproducible case can be run separately:

```shell
taskset -c 0-3 "$PY" -I benchmark.py case --mode native --scope envelope \
  --rows 10000 --size 256 --workers 1 --chunk 128 --repeats 7 --strict
```

## Measurement method and limits

- The deterministic synthetic input generator uses seed 42, deliberate duplicate
  and empty values, and identical input sizes/order in every mode. Each fresh
  case generates its own random encryption keys and nonces; no key, plaintext
  or ciphertext is stored in the aggregate records. Full envelope read fixtures
  use both trusted routes, generated using unmodified DCF before the comparison.
- Seven repetitions per direction, following one warmup, alternate direction
  order. Case order rotates across modes. Very short workloads (1 or 100 items)
  use respectively 100 or eight inner iterations per measured repeat to reduce
  clock noise; per-workload times are normalized. The last result of each repeat
  and warmup is verified against the original data/unmodified scalar reader
  outside timing. The accompanying contract tests exercise both directions and
  failure cases directly.
- Wall p50 is the median and p95 is nearest rank (with seven samples this is the
  maximum). CPU is the Python process's process time including its worker threads.
  RSS is process high-water KiB, including input/seed preparation, imports and
  warmup; it is not incremental allocator or native buffer profiling. Each case
  runs in its own process. Throughput divides total logical items by median time.
- Async cases execute the real registry/envelope async method and cap the
  default thread executor at the requested worker count. A concurrent 1 ms
  heartbeat records delay beyond its requested sleep. Each repetition reports
  p95 and maximum overshoot; the summary gives median per-repeat p95 and global
  maximum. This does not emulate a live ASGI server or guarantee service latency.
- Native admission checks actual Python byte buffers, a 1024-item limit, a bounded
  individual value size and separate 64 MiB input/output cap before copying any
  data. Rust detaches after making bounded owned copies. Crypto is sequential
  inside each native call; up to four independent callers can overlap in the
  experiment. These caps are not a process-wide RSS/fleet quota; Python inputs,
  native buffers, outputs and concurrent calls may coexist. Zeroizing owned
  scratch does not guarantee erasure of Python bytes or other provider buffers.
  Cancellation before worker execution can prevent dispatch; after dispatch
  it cannot undo work, and the result is discarded rather than replayed.
- Neither the direct research extension nor its comparison adapter is a supported
  public API. The ordinary raw DCF registry may snapshot a supplied sequence
  before reaching a backend, so this experiment is not a new global admission
  guarantee. No plaintext/key/ciphertext values or native exception details are
  printed by the harness. Only sanitized outcomes, digests and aggregate metrics
  are retained. The demonstration does not claim FIPS validation.

## Verification and provenance

The final research wheel was rebuilt and installed after formatting and a
correction to invalid-output count diagnostics (successful measured paths are
unchanged). All 12 research contract tests passed on that wheel; the separate
base-only wheel/sdist excludes this research directory, retains byte-identical
production package files, and passed 60 local API tests without the extension.
Rust formatting and strict Clippy and Python formatting/lint (E/F, intentional
research import ordering ignored) passed. This is local Linux evidence, not
native platform CI qualification. See [environment](results/environment.json)
and [verification](results/verification.json).

The raw JSONL retains the original measurements. For exact reconstruction of
the measured pre-format source, use only a disposable copy of this research
directory with `gzip -dc results/measured-source-delta.patch.gz | patch -R -p1`,
then check `sha256sum -c results/measured-sources.sha256`. The final wheel was
verified, not retimed, so the recorded hashes distinguish both wheels. The
reverse reconstruction was checked against every original measured source hash.
Regenerate the aggregate report/table with:

```shell
"$PY" -I summarize.py --primary results/primary.jsonl --remaining results/remaining.jsonl \
  --output RESULTS.md --csv results/summary.csv
```

## Integration boundary

If native acceleration were ever justified, it would need an explicitly optional
provider packaging design, full install/platform/security qualification and safe
bounded admission through the existing `BatchCryptoBackend` and
`AsyncBatchCryptoBackend` protocols. Adding those pairs to a configured local
backend changes which existing opt-in Django ORM groups and maintenance windows
are eligible for batching. That would need actual database benchmarks and race,
lease, resolver/PQC fence, pending window, compare-under-lock and checkpoint
regression tests. Never bypass DCF envelope authentication or replace guarded
writes with a native SQL update. Native raw AES acceleration does not accelerate
Vault HTTP, change `from_db_value` behavior, or prove that a migration is faster.
The prototype does not implement these changes.
