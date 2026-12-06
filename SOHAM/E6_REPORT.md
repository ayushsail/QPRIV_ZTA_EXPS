# E6 — ML-DSA Benchmark Report

**Project:** QPriv-ZTA — Privacy-Preserving Behavioral Biometric Continuous Authentication for Zero Trust Architectures

**Run ID:** `E6-20261203T211903Z-1c2ac5`

**Status:** **COMPLETED**

**Started (UTC):** 2026-12-03T21:19:03.603986Z

**Finished (UTC):** 2026-12-03T21:19:49.742739Z

This report contains only measurements produced by the run identified above. Every latency row is retained in `results/raw/E6_mldsa.csv`; failed trials, if any, remain in that file and are not silently removed.

## 1. Objective and scope

Benchmark the standardized ML-DSA-44, ML-DSA-65 and ML-DSA-87 parameter sets through the Open Quantum Safe liboqs Python binding. The experiment measures key generation, signing and verification, verifies that valid descriptors are accepted, and checks that modified descriptors, modified signatures and unrelated signing keys are rejected.

**Measured boundary:** one Python call into the locally built liboqs shared library, including ctypes argument marshalling and returned-byte allocation. Network, TLS, storage, ZKP proving and policy-engine latency are outside E6.

## 2. Implementation and provenance

| Item | Value |
|---|---|
| Operating system | Windows 10 Pro 22H2 build 19045 |
| CPU | Intel(R) Core(TM) i7-8550U CPU @ 1.80GHz |
| Physical / logical cores | 4 / 8 |
| RAM | 7.9 GB |
| Python | 3.13.7 |
| Python executable | C:\Users\SOHAM\qpriv-zta-experiments\.venv\Scripts\python.exe |
| liboqs | 0.16.0 |
| liboqs-python | 0.16.0.2 |
| liboqs install prefix | C:\Users\SOHAM\qpriv-zta-experiments\vendor\liboqs-install |
| liboqs shared library | C:\Users\SOHAM\qpriv-zta-experiments\vendor\liboqs-install\bin\oqs.dll |
| liboqs shared library SHA-256 | 271101deb612f987fe7c9e39d9dd2b7295c91fc50d600503616cea9d01f16668 |
| liboqs source commit | 5a1a854b0dc9f2141bdc771c555ee60c37950183 |
| liboqs source tag | 0.16.0 |
| liboqs build type | Release |
| BUILD_SHARED_LIBS | ON |
| OQS_USE_OPENSSL | OFF |
| Minimal build | KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87 |
| Compiler | C:/Program Files (x86)/Microsoft Visual Studio/2019/BuildTools/VC/Tools/MSVC/14.29.30133/bin/Hostx64/x64/cl.exe (version 19.29.30159.0) |
| CMake | cmake version 4.5.1 |
| Ninja | 1.13.2.git.kitware.jobserver-pipe-1 |
| Git | git version 2.50.1.windows.1 |
| Repository commit | 4b20302f195f72bed0eee008afbd589e51a4f3db |
| Config SHA-256 | ebb0ce8984702395dc1afa066f0e4d83767242ab5cedb152b433e3a3d6e19372 |

**Python packages:** `PyYAML` 6.0.4, `liboqs-python` 0.16.0.2, `matplotlib` 3.11.2, `numpy` 2.5.5, `pandas` 3.1.2, `psutil` 7.2.2, `pytest` 9.2.0

**Build warning retained:** liboqs was compiled with MSVC 19.29. The build emitted a warning that liboqs cannot guarantee its optimization barrier on a non-GNUC/Clang toolchain and that generated assembly should be verified. E6 therefore reports functional performance only; it is not a constant-time or side-channel evaluation.

## 3. Protocol descriptor

The signed message is a canonical JSON protocol descriptor with a domain separator (`QPZTA/v1/descriptor\x00`). It contains the server identity, ML-KEM public-key hash, key ID, algorithm identifier, protocol version, validity interval, session ID and challenge ID. The exact definition is in `src/qpriv_zta/canonical.py`.

| Parameter set | Key ID | Descriptor SHA-256 | Descriptor bytes | Public key bytes | Signature bytes | Initial verify |
|---|---|---|---|---|---|---|
| ML-DSA-44 | qpriv-e6-ml-dsa-44-8174099241cc406b9b94e6d39f32a052 | cd3b25f5f62017b90bda1d10872bfe9072d5ac8f3e843ae67ab26803956b06b0 | 547 | 1312 | 2420 | yes |
| ML-DSA-65 | qpriv-e6-ml-dsa-65-783fba014cde4d19ac3b3abe09377458 | 8cea2309826e72652a35bb50e82389dd9874bba2c330dd35ba359264d1fc1e64 | 547 | 1952 | 3309 | yes |
| ML-DSA-87 | qpriv-e6-ml-dsa-87-c57aaf499ee142c59b517068263f2a61 | efbe134a7a754b7d2ba12b8cf818035e6759ce9d5e15f86e4107b3b211fe74d9 | 547 | 2592 | 4627 | yes |

The full descriptor field values are retained in `results/raw/E6_descriptors.csv`. No private key, KEM secret key or raw signature is written to the report.

## 4. Algorithm availability and object sizes

| Parameter set | Status | NIST level | PK bytes | Expected PK | SK bytes | Expected SK | Sig bytes | Expected sig | Sizes match | Reason |
|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | AVAILABLE | 2 | 1312 | 1312 | 2560 | 2560 | 2420 | 2420 | yes |  |
| ML-DSA-65 | AVAILABLE | 3 | 1952 | 1952 | 4032 | 4032 | 3309 | 3309 | yes |  |
| ML-DSA-87 | AVAILABLE | 5 | 2592 | 2592 | 4896 | 4896 | 4627 | 4627 | yes |  |

Expected sizes are the FIPS 204 / configured values. A size mismatch is treated as a failed preflight, not as a successful benchmark of a different algorithm.

| Parameter set | Message bytes | Public key bytes | Secret key bytes | Signature bytes | PK match | SK match | Sig match |
|---|---|---|---|---|---|---|---|
| ML-DSA-44 | 547 | 1312 | 2560 | 2420 | yes | yes | yes |
| ML-DSA-65 | 547 | 1952 | 4032 | 3309 | yes | yes | yes |
| ML-DSA-87 | 547 | 2592 | 4896 | 4627 | yes | yes | yes |

## 5. Latency results

Warm-up operations were excluded from the statistics. The configured run used **50** warm-up and **1000** measured iterations per operation and parameter set, in batches of **250**. The timer was `time.perf_counter_ns`. P95 uses linear interpolation and standard deviation is the sample standard deviation (ddof=1). Latency statistics use successful measured calls; failures remain in the raw data.

| Parameter set | Operation | n total | n success | n failure | Median (ms) | P95 (ms) | Min (ms) | Max (ms) | Mean (ms) | Std (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | keygen | 1000 | 1000 | 0 | 0.3468 | 0.5197 | 0.1665 | 11.7159 | 0.3684 | 0.3781 |
| ML-DSA-44 | sign | 1000 | 1000 | 0 | 1.1487 | 3.3256 | 0.2962 | 35.3992 | 1.5503 | 2.1243 |
| ML-DSA-44 | verify | 1000 | 1000 | 0 | 0.4093 | 0.8072 | 0.1920 | 34.8926 | 0.5370 | 1.3241 |
| ML-DSA-65 | keygen | 1000 | 1000 | 0 | 0.5181 | 0.8160 | 0.2544 | 20.2347 | 0.5795 | 0.8077 |
| ML-DSA-65 | sign | 1000 | 1000 | 0 | 1.3984 | 4.8169 | 0.3796 | 32.9365 | 1.9958 | 2.4206 |
| ML-DSA-65 | verify | 1000 | 1000 | 0 | 0.5546 | 0.7718 | 0.2429 | 23.5695 | 0.6137 | 1.1677 |
| ML-DSA-87 | keygen | 1000 | 1000 | 0 | 0.8107 | 1.3191 | 0.3624 | 35.2405 | 0.9408 | 1.7269 |
| ML-DSA-87 | sign | 1000 | 1000 | 0 | 1.6503 | 4.8048 | 0.5364 | 40.4099 | 2.2170 | 2.5821 |
| ML-DSA-87 | verify | 1000 | 1000 | 0 | 0.6956 | 0.9523 | 0.3769 | 15.9223 | 0.7400 | 0.6867 |

Key generation: ML-DSA-44 0.3468 ms, ML-DSA-65 0.5181 ms, ML-DSA-87 0.8107 ms. The lowest median in this run was ML-DSA-44 (0.3468 ms).

Signing: ML-DSA-44 1.1487 ms, ML-DSA-65 1.3984 ms, ML-DSA-87 1.6503 ms. The lowest median in this run was ML-DSA-44 (1.1487 ms).

Verification: ML-DSA-44 0.4093 ms, ML-DSA-65 0.5546 ms, ML-DSA-87 0.6956 ms. The lowest median in this run was ML-DSA-44 (0.4093 ms).

**Batch medians (ms).** This table shows run-to-run stability inside the measurement run.

| Parameter set | Operation | Batch 0 | Batch 1 | Batch 2 | Batch 3 |
|---|---|---|---|---|---|
| ML-DSA-44 | keygen | 0.3657 | 0.3497 | 0.3440 | 0.3267 |
| ML-DSA-44 | sign | 1.1580 | 1.1997 | 1.1106 | 1.1490 |
| ML-DSA-44 | verify | 0.4116 | 0.4338 | 0.4010 | 0.3762 |
| ML-DSA-65 | keygen | 0.6270 | 0.5020 | 0.4809 | 0.6153 |
| ML-DSA-65 | sign | 1.3398 | 1.7926 | 1.2660 | 1.2855 |
| ML-DSA-65 | verify | 0.5521 | 0.5485 | 0.5787 | 0.5591 |
| ML-DSA-87 | keygen | 0.6593 | 0.8080 | 0.9328 | 0.9885 |
| ML-DSA-87 | sign | 1.7652 | 1.5486 | 1.4994 | 1.7514 |
| ML-DSA-87 | verify | 0.6899 | 0.6963 | 0.7012 | 0.7040 |

### Figures

![Median ML-DSA latency](figures/E6_latency_median.png)

![ML-DSA latency distributions](figures/E6_latency_distribution.png)

![ML-DSA object sizes](figures/E6_sizes.png)

### Repeatability across retained runs

The raw CSV retains **2** complete run(s). The primary tables and figures above use `E6-20261203T211903Z-1c2ac5` only; runs are not pooled. Each run's manifest records the code revision, backend and environment used for that run.

| Run | Started (UTC) | Status | Commit | liboqs | Iterations |
|---|---|---|---|---|---|
| E6-20261203T211623Z-56a15c | 2026-12-03T21:16:23.062781Z | COMPLETED | 973a580df32b | 0.16.0 | 1000 |
| E6-20261203T211903Z-1c2ac5 | 2026-12-03T21:19:03.603986Z | COMPLETED | 4b20302f195f | 0.16.0 | 1000 |

| Parameter set | Operation | 20261203T211623Z median (ms) | 20261203T211623Z P95 (ms) | 20261203T211903Z median (ms) | 20261203T211903Z P95 (ms) |
|---|---|---|---|---|---|
| ML-DSA-44 | keygen | 0.1991 | 0.4350 | 0.3468 | 0.5197 |
| ML-DSA-44 | sign | 0.7718 | 2.3700 | 1.1487 | 3.3256 |
| ML-DSA-44 | verify | 0.4065 | 0.9497 | 0.4093 | 0.8072 |
| ML-DSA-65 | keygen | 0.6771 | 1.1629 | 0.5181 | 0.8160 |
| ML-DSA-65 | sign | 1.6177 | 4.8106 | 1.3984 | 4.8169 |
| ML-DSA-65 | verify | 0.6859 | 1.0373 | 0.5546 | 0.7718 |
| ML-DSA-87 | keygen | 1.2778 | 2.0013 | 0.8107 | 1.3191 |
| ML-DSA-87 | sign | 2.0057 | 6.2674 | 1.6503 | 4.8048 |
| ML-DSA-87 | verify | 0.9641 | 1.4141 | 0.6956 | 0.9523 |

Differences between retained runs are shown as measured. They reflect machine state and scheduler variability; no run was discarded or replaced on the basis of its timings.

## 6. Signature verification tests

Each case was executed for the configured number of trials. A positive case must be accepted; every negative case must be rejected. Length-check exceptions are recorded as rejections with the exception type. A failed test remains in the raw log.

| Parameter set | Trials | Passed | Failed | All cases passed |
|---|---|---|---|---|
| ML-DSA-44 | 2100 | 2100 | 0 | yes |
| ML-DSA-65 | 2100 | 2100 | 0 | yes |
| ML-DSA-87 | 2100 | 2100 | 0 | yes |

### Per-case results

| Parameter set | Case | Description | Trials | Accepted | Rejected | Errors | Passed | Failed | All passed | Median (ms) | P95 (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4236 | 0.4967 |
| ML-DSA-44 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3721 | 0.5153 |
| ML-DSA-44 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3436 | 0.5836 |
| ML-DSA-44 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3755 | 0.5421 |
| ML-DSA-44 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3419 | 0.5080 |
| ML-DSA-44 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3381 | 0.4613 |
| ML-DSA-44 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3838 | 0.5193 |
| ML-DSA-44 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3264 | 0.4878 |
| ML-DSA-44 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.2702 | 0.3941 |
| ML-DSA-44 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3272 | 0.4321 |
| ML-DSA-44 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3424 | 0.4399 |
| ML-DSA-44 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.2824 | 0.3587 |
| ML-DSA-44 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3111 | 0.3545 |
| ML-DSA-44 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.2831 | 0.3955 |
| ML-DSA-44 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0461 | 0.0684 |
| ML-DSA-44 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0459 | 0.0955 |
| ML-DSA-44 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3869 | 0.4986 |
| ML-DSA-44 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0413 | 0.0908 |
| ML-DSA-44 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4085 | 0.5877 |
| ML-DSA-44 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0203 | 0.0537 |
| ML-DSA-44 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 0.4103 | 0.4758 |
| ML-DSA-65 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5014 | 0.7649 |
| ML-DSA-65 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6099 | 0.8968 |
| ML-DSA-65 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4763 | 0.8919 |
| ML-DSA-65 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5447 | 0.7851 |
| ML-DSA-65 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6298 | 0.8656 |
| ML-DSA-65 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5200 | 0.8574 |
| ML-DSA-65 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5106 | 0.7163 |
| ML-DSA-65 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6174 | 0.8280 |
| ML-DSA-65 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6061 | 0.9024 |
| ML-DSA-65 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5942 | 1.3029 |
| ML-DSA-65 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5822 | 1.1455 |
| ML-DSA-65 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5029 | 0.7087 |
| ML-DSA-65 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6963 | 0.9505 |
| ML-DSA-65 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6363 | 0.8570 |
| ML-DSA-65 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0637 | 0.1017 |
| ML-DSA-65 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0586 | 0.0833 |
| ML-DSA-65 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6061 | 0.7612 |
| ML-DSA-65 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0585 | 0.0874 |
| ML-DSA-65 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7051 | 0.8231 |
| ML-DSA-65 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0212 | 0.0349 |
| ML-DSA-65 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 0.5710 | 0.8001 |
| ML-DSA-87 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6752 | 0.8954 |
| ML-DSA-87 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7565 | 1.1304 |
| ML-DSA-87 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7631 | 1.1196 |
| ML-DSA-87 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7119 | 1.0775 |
| ML-DSA-87 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.9472 | 1.0867 |
| ML-DSA-87 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6564 | 0.7602 |
| ML-DSA-87 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0592 | 1.8361 |
| ML-DSA-87 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.9838 | 1.1631 |
| ML-DSA-87 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0337 | 1.1236 |
| ML-DSA-87 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6878 | 0.9777 |
| ML-DSA-87 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.1265 | 1.8743 |
| ML-DSA-87 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6977 | 1.8886 |
| ML-DSA-87 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7446 | 1.1101 |
| ML-DSA-87 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8534 | 1.2519 |
| ML-DSA-87 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0530 | 0.1271 |
| ML-DSA-87 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0573 | 0.1579 |
| ML-DSA-87 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0317 | 1.1684 |
| ML-DSA-87 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0607 | 0.1302 |
| ML-DSA-87 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.9865 | 1.8963 |
| ML-DSA-87 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0321 | 0.0459 |
| ML-DSA-87 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 0.8330 | 0.9140 |

## 7. Failures and integrity checks

No failed measured benchmark trials and no failed verification tests were recorded in this run.

## 8. Interpretation

For every executed parameter set, the measured public-key, secret-key and signature sizes matched the configured FIPS 204 sizes.
All recorded positive and negative verification trials matched their expected outcome: valid descriptors were accepted, and modified descriptors, modified signatures and unrelated keys were rejected.
These are functional and performance checks on one software implementation, not a proof of implementation security.

The latency ranking in this run should be read as a property of this Windows machine, this liboqs build and the Python-visible call boundary. It is not a universal ranking of ML-DSA parameter sets, and it is not an end-to-end authentication latency. E6 does not measure TLS, ML-KEM encapsulation, ZKP proving, policy evaluation or device I/O.

The result also does not establish side-channel resistance. The liboqs build warned that its optimization barrier is not guaranteed on MSVC. A constant-time or leakage assessment would require a separate, appropriately controlled experiment.

## 9. Limitations and deviations

- Single machine, single operating-system family; 2 complete run(s) are retained and the primary tables use the latest. No CPU pinning, isolated core or real-time scheduling.
- Python-visible timing includes ctypes and object allocation; it is not a pure C-call cycle count.
- Garbage collection was disabled during timed loops as configured; this is recorded in the manifest and raw rows.
- CPU frequency scaling, background processes and thermal state were not controlled beyond closing other work.
- Parameter sets were measured sequentially in the fixed order ML-DSA-44, ML-DSA-65, ML-DSA-87; raw rows were appended between parameter-set blocks, outside the timed calls. Measurement order, cache state and thermal history were not randomized.
- The descriptor uses a real ML-KEM-768 public-key hash, but E6 does not benchmark ML-KEM or establish an integrated handshake.
- liboqs was built locally from tag 0.16.0 with a minimal algorithm set; the exact source commit and build flags are in the manifest.
- The prototype uses software-held keys. No hardware-backed key storage or attestation is evaluated.
- E6 does not compare against the manuscript's unverified performance figures; no prior ML-DSA benchmark exists in this repository.

## 10. Reproducibility

```text
scripts/build_liboqs.bat
.venv\Scripts\python.exe scripts\run_e6.py --config configs\e6_config.yaml
```

Raw and processed artefacts:

- `results/raw/E6_mldsa.csv` — measured trials
- `results/raw/E6_warmup.csv` — warm-up trials, `reportable=false`
- `results/raw/E6_descriptors.csv` — descriptors, hashes and initial verification
- `results/raw/E6_verification_tests.csv` — positive and negative verification trials
- `results/raw/E6_availability.csv` — parameter-set availability and size checks
- `results/raw/manifests/E6_run_<run_id>.json` — run manifest
- `results/processed/E6_summary.csv` — latency summary for the reported run
- `results/processed/E6_summary_all_runs.csv` — latency summaries for every retained run
- `results/processed/E6_summary_by_batch.csv` — per-batch stability
- `results/processed/E6_sizes.csv` — object sizes
- `results/processed/E6_verification_summary.csv` — verification-case summary
- `figures/E6_latency_median.png`, `figures/E6_latency_distribution.png`, `figures/E6_sizes.png`

The run manifest records the config hash, code hashes, library versions, compiler, hardware, OS and raw-data paths. Re-running the harness appends a new `run_id` block to the raw CSVs; it does not edit earlier raw rows.

---

_Generated from measured CSV data by `src/qpriv_zta/experiments/e6_analysis.py`._
