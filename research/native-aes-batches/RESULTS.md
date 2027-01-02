# Measured results

All workload times below are wall-clock medians in milliseconds. Speedup ratios are baseline time divided by native time (greater than 1 is faster). The full repeated values, p95, CPU, RSS and async heartbeat are in the aggregate JSONL and [flat comparison table](results/summary.csv). See the [method and preregistered criterion](README.md).

## Primary gate: actual strict DCF envelopes

| Value size | Operation | Current | Optimized Python | Native | Native / faster Python | Gate ≥1.25× |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 64 B | encrypt | 168.059 | 70.851 | 67.582 | 1.048× | Fail |
| 64 B | decrypt | 176.910 | 161.290 | 124.276 | 1.298× | Pass |
| 256 B | encrypt | 137.950 | 74.566 | 65.778 | 1.134× | Fail |
| 256 B | decrypt | 186.291 | 136.673 | 117.714 | 1.161× | Fail |

**Decision: primary threshold fails. Do not integrate a runtime Rust backend from this research.**

| Value size | Mode | Encrypt p95 ms | Decrypt p95 ms | Encrypt CPU p50 ms | Decrypt CPU p50 ms | Peak RSS KiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 64 B | current | 237.738 | 269.204 | 168.057 | 176.635 | 40,168 |
| 64 B | python | 186.502 | 186.090 | 70.845 | 160.547 | 40,380 |
| 64 B | native | 107.533 | 215.531 | 67.586 | 124.277 | 40,676 |
| 256 B | current | 175.067 | 220.409 | 137.924 | 186.254 | 45,760 |
| 256 B | python | 117.230 | 166.754 | 74.566 | 136.673 | 45,956 |
| 256 B | native | 129.999 | 141.382 | 65.780 | 117.717 | 46,260 |

## Representative remaining cases

These are distinct scenarios, not substitutes for the primary gate. Raw and kernel results do not include DCF authenticated envelope framing.

| Scope | Values × size | API / callers | Operation | Current | Optimized Python | Native | Native / faster baseline |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| raw | 10,000 × 64 B | sync / 1 | encrypt | 90.209 | 27.002 | 17.637 | 1.531× |
| raw | 10,000 × 64 B | sync / 1 | decrypt | 107.485 | 22.021 | 15.660 | 1.406× |
| raw | 10,000 × 256 B | sync / 1 | encrypt | 94.546 | 22.281 | 20.368 | 1.094× |
| raw | 10,000 × 256 B | sync / 1 | decrypt | 95.216 | 23.336 | 16.348 | 1.427× |
| kernel | 10,000 × 64 B | sync / 1 | encrypt | — | 20.524 | 13.366 | 1.535× |
| kernel | 10,000 × 64 B | sync / 1 | decrypt | — | 13.791 | 11.667 | 1.182× |
| kernel | 10,000 × 256 B | sync / 1 | encrypt | — | 56.834 | 21.091 | 2.695× |
| kernel | 10,000 × 256 B | sync / 1 | decrypt | — | 32.837 | 18.984 | 1.730× |
| kernel | 10,000 × 4096 B | sync / 1 | encrypt | — | 109.606 | 99.758 | 1.099× |
| kernel | 10,000 × 4096 B | sync / 1 | decrypt | — | 104.716 | 100.504 | 1.042× |
| raw | 100,000 × 64 B | sync / 1 | encrypt | 1305.168 | 364.054 | 213.800 | 1.703× |
| raw | 100,000 × 64 B | sync / 1 | decrypt | 1002.766 | 284.564 | 250.800 | 1.135× |
| envelope | 100,000 × 64 B | sync / 1 | encrypt | 1543.449 | 916.103 | 650.544 | 1.408× |
| envelope | 100,000 × 64 B | sync / 1 | decrypt | 2374.103 | 1425.027 | 1105.161 | 1.289× |
| raw | 10,000 × 4096 B | sync / 1 | encrypt | 165.916 | 98.262 | 98.054 | 1.002× |
| raw | 10,000 × 4096 B | sync / 1 | decrypt | 208.390 | 84.650 | 95.077 | 0.890× |
| envelope | 10,000 × 4096 B | sync / 1 | encrypt | 218.771 | 97.305 | 218.441 | 0.445× |
| envelope | 10,000 × 4096 B | sync / 1 | decrypt | 303.602 | 127.185 | 263.253 | 0.483× |
| envelope | 10,000 × 256 B | async / 1 | encrypt | 1917.018 | 190.752 | 329.173 | 0.579× |
| envelope | 10,000 × 256 B | async / 1 | decrypt | 1438.634 | 357.185 | 433.789 | 0.823× |
| envelope | 10,000 × 256 B | async / 4 | encrypt | 3369.443 | 141.957 | 174.581 | 0.813× |
| envelope | 10,000 × 256 B | async / 4 | decrypt | 3387.077 | 235.904 | 211.251 | 1.117× |
| envelope | 10,000 × 256 B | sync / 4 | encrypt | 529.128 | 143.151 | 74.350 | 1.925× |
| envelope | 10,000 × 256 B | sync / 4 | decrypt | 361.873 | 178.591 | 171.847 | 1.039× |

## Secondary gates and event-loop responsiveness

Each direction compares against the mode with the faster median for that scenario, including the corresponding p95, memory and heartbeat. These are sample-based checks, not engineering guarantees. Kernel rows are included in RSS only.

| Gate | Satisfying comparisons | Largest excess over allowed margin |
| --- | ---: | --- |
| Small/single p95 | 28/40 | 3.723 ms (envelope, async, batch, n=100, size=64, callers=1, decrypt) |
| Process peak RSS | 110/110 | 0.000 KiB (raw, async, batch, n=10000, size=64, callers=4, encrypt) |
| Async heartbeat p95 gap | 44/44 | 0.000 ms (raw, async, batch, n=10000, size=256, callers=4, decrypt) |

| Actual envelope async n=10,000 × 256 B | Mode | Encrypt heartbeat median p95 ms | Decrypt heartbeat median p95 ms |
| --- | --- | ---: | ---: |
| 1 caller(s) | current | 1.161 | 0.987 |
| 1 caller(s) | python | 1.841 | 2.262 |
| 1 caller(s) | native | 2.991 | 2.808 |
| 4 caller(s) | current | 3.156 | 3.412 |
| 4 caller(s) | python | 3.133 | 3.701 |
| 4 caller(s) | native | 3.669 | 3.117 |

## Interpretation

The optimized Python comparator already removes repeated dispatch and batches OS RNG requests; its speedup against current DCF is not a Rust-specific gain. The primary Rust increment must beat that comparator. A separate Python-batching proposal may be worth validating, but this experiment does not implement it or change field/maintenance behavior. Large raw and concurrent cases cannot overturn the primary decision. No actual PostgreSQL ORM, migration, Vault, or production workload was measured here; no database or application latency claim follows from these numbers.

The secondary small/single latency gate also fails in this sample; the memory and heartbeat bounds are met. Some 4 KiB and async workloads are slower than optimized Python, so the 100,000-value result does not justify unconditional native adoption. The measurements are a single controlled Linux host with cloud variability, not a general performance guarantee. Seven repeats give a coarse p95; raw samples are retained. Across modes/scenarios, independent random keys and nonces yield different ciphertext while logical inputs and lengths/order are controlled and both directions are checked.

Comparison groups: 55; process cases: 162. Aggregate provenance:

- `primary.jsonl` SHA256 `d03fcf436bae852f8b326af5540bc49212bf6889dc99fb38088d66b051d0c70e`.
- `remaining.jsonl` SHA256 `a066d40b79c7c48212e338903c1fc19ca22a15e3afa7f1e6dd4e297126f14b6b`.
