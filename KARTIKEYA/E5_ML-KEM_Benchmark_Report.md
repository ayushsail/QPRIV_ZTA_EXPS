# QPriv-ZTA Experiment E5: ML-KEM Benchmark Report

- Run ID: `E5_20261204T145229Z`
- Date (UTC): 2026-12-04T14:52:38Z
- Git commit: `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af`

## 1. Experiment Aim and Objectives

Measure the computational and communication cost of the ML-KEM key-establishment operations used by QPriv-ZTA, using the Open Quantum Safe `liboqs` C library via the `liboqs-python` binding. The benchmark covers ML-KEM-512, ML-KEM-768, and ML-KEM-1024 and reports key generation, encapsulation, and decapsulation latency, cryptographic artifact sizes, success/failure rates, and process-level resource observations.

## 2. Hardware and Software Environment

- OS: Windows 11 (10.0.26300)
- Machine: AMD64
- CPU: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD
- Logical cores: 16 (physical: 8)
- RAM: 15.34 GiB
- Python: 3.13.14
- liboqs version: 0.16.0
- liboqs-python version: 0.16.0.2 (package: 0.16.0.2)
- CPU power/perf profile: Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)
- Git commit: `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af`

## 3. ML-KEM Parameter Sets Tested

- ML-KEM-512: available and benchmarked
- ML-KEM-768: available and benchmarked
- ML-KEM-1024: available and benchmarked

## 4. Implementation and Library Versions

- Binding: `oqs.KeyEncapsulation` from `liboqs-python` (Open Quantum Safe).
- Enabled KEM mechanisms (from implementation): Classic-McEliece-348864, Classic-McEliece-348864f, Classic-McEliece-460896, Classic-McEliece-460896f, Classic-McEliece-6688128, Classic-McEliece-6688128f, Classic-McEliece-6960119, Classic-McEliece-6960119f, Classic-McEliece-8192128, Classic-McEliece-8192128f, HQC-1, HQC-3, HQC-5, Kyber512, Kyber768, Kyber1024, ML-KEM-512, ML-KEM-768, ML-KEM-1024, NTRU-HPS-2048-509, NTRU-HPS-2048-677, NTRU-HPS-4096-821, NTRU-HPS-4096-1229, NTRU-HRSS-701, NTRU-HRSS-1373, sntrup761, FrodoKEM-640-AES, FrodoKEM-640-SHAKE, FrodoKEM-976-AES, FrodoKEM-976-SHAKE, FrodoKEM-1344-AES, FrodoKEM-1344-SHAKE, eFrodoKEM-640-AES, eFrodoKEM-640-SHAKE, eFrodoKEM-976-AES, eFrodoKEM-976-SHAKE, eFrodoKEM-1344-AES, eFrodoKEM-1344-SHAKE
- Timing API: `time.perf_counter_ns()` (monotonic, high-resolution). Durations converted to milliseconds for reporting.
- The benchmark measures key generation, encapsulation, and decapsulation as separate operations (no CSV/console/file I/O inside timed regions).

## 5. Correctness-Test Methodology and Results

Before benchmarking each parameter set, a round-trip correctness test was run: generate key pair, encapsulate to public key, decapsulate ciphertext with secret key, and assert sender/receiver shared secrets match exactly. No secret-key or shared-secret values were logged; only agreement status and lengths were recorded.

| Parameter set | Trials | Successful | Failed | Shared-secret agreement |
|---|---:|---:|---:|---|
| ML-KEM-512 | 20 | 20 | 0 | True |
| ML-KEM-768 | 20 | 20 | 0 | True |
| ML-KEM-1024 | 20 | 20 | 0 | True |

## 6. Benchmark Methodology

- Warm-up: 50 untimed operations per operation type per batch (excluded from results).
- Measured iterations: 3 batches x 1000 iterations = 3000 measured iterations per operation per parameter set.
- Key generation: timed `generate_keypair()` only (fresh generation per iteration).
- Encapsulation: timed `encap_secret(public_key)` only, using a public key generated before the measured loop.
- Decapsulation: timed `decap_secret(ciphertext)` only, using a precomputed pool of 100 ciphertexts generated outside the timed region; ciphertext generation is excluded from decapsulation timing.
- Resource sampling: process-level CPU% (`psutil.cpu_percent`) and RSS memory (MB) sampled per iteration (non-blocking). This is process-level, not per-operation isolated micro-measurement.
- Throughput: separate fixed-count probe (2000 ops) timed as a single batch after 20 warmup operations; reported as ops/sec. Throughput is not inferred from the single fastest iteration.

## 7. Warm-up and Iteration Counts

- Warm-up count (per op/batch): 50
- Batches: 3
- Iterations per batch: 1000
- Total measured per op/parameter set: 3000

## 8. Key Generation Results

| Parameter set | N | Median (ms) | P95 (ms) | Min (ms) | Max (ms) | Mean (ms) | Std dev (ms) | Success | Fail | Fail rate | Throughput (ops/s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-1024 | 3000 | 0.193500 | 0.237705 | 0.175700 | 0.750600 | 0.202093 | 0.027520 | 3000 | 0 | 0.000000 | 5426.07 |
| ML-KEM-512 | 3000 | 0.165000 | 0.189505 | 0.148400 | 0.576300 | 0.168842 | 0.015193 | 3000 | 0 | 0.000000 | 6667.99 |
| ML-KEM-768 | 3000 | 0.178800 | 0.223715 | 0.160700 | 0.424100 | 0.185317 | 0.019813 | 3000 | 0 | 0.000000 | 5755.63 |

## 9. Encapsulation Results

| Parameter set | N | Median (ms) | P95 (ms) | Min (ms) | Max (ms) | Mean (ms) | Std dev (ms) | Success | Fail | Fail rate | Throughput (ops/s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-1024 | 3000 | 0.192000 | 0.224000 | 0.175300 | 0.332400 | 0.197014 | 0.012957 | 3000 | 0 | 0.000000 | 5442.02 |
| ML-KEM-512 | 3000 | 0.168300 | 0.204725 | 0.152600 | 0.298600 | 0.173483 | 0.013716 | 3000 | 0 | 0.000000 | 6255.81 |
| ML-KEM-768 | 3000 | 0.178300 | 0.224320 | 0.163400 | 0.468700 | 0.185510 | 0.020854 | 3000 | 0 | 0.000000 | 5903.77 |

## 10. Decapsulation Results

| Parameter set | N | Median (ms) | P95 (ms) | Min (ms) | Max (ms) | Mean (ms) | Std dev (ms) | Success | Fail | Fail rate | Throughput (ops/s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-1024 | 3000 | 0.053800 | 0.067700 | 0.050300 | 0.259100 | 0.056216 | 0.008234 | 3000 | 0 | 0.000000 | 19712.07 |
| ML-KEM-512 | 3000 | 0.027900 | 0.029900 | 0.024700 | 2.800900 | 0.029266 | 0.050665 | 3000 | 0 | 0.000000 | 40243.55 |
| ML-KEM-768 | 3000 | 0.039400 | 0.046300 | 0.035800 | 0.116800 | 0.040460 | 0.004721 | 3000 | 0 | 0.000000 | 27629.88 |

## 11. Cryptographic Size Comparison

Sizes below are reported by the liboqs implementation (`kem.details`) for the measured parameter set.

| Parameter set | Public key (B) | Secret key (B) | Ciphertext (B) | Shared secret (B) |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 800 | 1632 | 768 | 32 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

## 12. CPU and Memory Observations

Resource usage was sampled at process level (RSS MB, CPU percent). These samples indicate the benchmark process footprint during the run, not isolated per-operation hardware cost.
- CPU power/perf profile (best-effort): Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)
- Background workload: not fully controlled by script; user should avoid heavy concurrent workloads for stable measurements. Slow samples were retained.

## 13. Throughput Results

Throughput was measured with a separate fixed-count probe (not inferred from the fastest iteration).

| Parameter set | Operation | Ops counted | Elapsed (s) | Throughput (ops/s) |
|---|---|---:|---:|---:|
| ML-KEM-512 | keygen | 2000 | 0.299940 | 6667.99 |
| ML-KEM-512 | encaps | 2000 | 0.319703 | 6255.81 |
| ML-KEM-512 | decaps | 2000 | 0.049697 | 40243.55 |
| ML-KEM-768 | keygen | 2000 | 0.347486 | 5755.63 |
| ML-KEM-768 | encaps | 2000 | 0.338767 | 5903.77 |
| ML-KEM-768 | decaps | 2000 | 0.072385 | 27629.88 |
| ML-KEM-1024 | keygen | 2000 | 0.368591 | 5426.07 |
| ML-KEM-1024 | encaps | 2000 | 0.367511 | 5442.02 |
| ML-KEM-1024 | decaps | 2000 | 0.101461 | 19712.07 |

## 14. Figures and Tables

- `figures/E5_kg_latency_comparison.png`
- `figures/E5_enc_latency_comparison.png`
- `figures/E5_decap_latency_comparison.png`
- `figures/E5_latency_distribution_comparison.png`
- `figures/E5_size_comparison.png`

## 15. Failed Trials and Limitations

- No operation failures were observed in the measured benchmark iterations.
- Process-level CPU/memory sampling is coarse; do not interpret as isolated per-operation memory cost.
- Results are machine- and build-specific (liboqs build options, CPU frequency scaling, OS scheduler).
- The repository did not contain `13ExperimentsGuide.md`; this implementation follows the E5 specification provided in the task prompt.

## 16. Interpretation of Actual Findings

The reported values are the actual measured values from this run. Any performance ordering across parameter sets should be interpreted from the summary table above; this report does not assume a trend beyond the observed measurements. Cryptographic sizes are the implementation-reported sizes for the selected ML-KEM parameter sets.

## 17. Reproducibility Details

- Raw CSV: `results/raw/E5_mlkem.csv` (one row per measured operation)
- Processed summaries: `results/processed/E5_mlkem_summary.csv`, `results/processed/E5_mlkem_sizes.csv`, `results/processed/E5_mlkem_correctness.csv`
- Environment JSON: `logs/E5_environment.json`
- Run ID: `E5_20261204T145229Z`

## 18. Final E5 Conclusion

E5 completed. Correctness tests passed (shared-secret agreement) for all available tested parameter sets, and benchmark measurements were recorded with monotonic high-resolution timing. See the summary tables and raw CSV for the measured latencies and sizes.
