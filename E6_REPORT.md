# E6 — ML-DSA Benchmark Report

**Project:** QPriv-ZTA — Privacy-Preserving Behavioral Biometric Continuous Authentication for Zero Trust Architectures

**Run ID:** `E6-20261203T211623Z-56a15c`

**Status:** **COMPLETED**

**Started (UTC):** 2026-12-03T21:16:23.062781Z

**Finished (UTC):** 2026-12-03T21:17:07.200247Z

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
| liboqs shared library | n/a |
| OpenSSL used | n/a |
| Minimal build | KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87 |
| Compiler | C:/Program Files (x86)/Microsoft Visual Studio/2019/BuildTools/VC/Tools/MSVC/14.29.30133/bin/Hostx64/x64/cl.exe (version 19.29.30159.0) |
| CMake | cmake version 4.5.1 |
| Ninja | 1.13.2.git.kitware.jobserver-pipe-1 |
| Git | git version 2.50.1.windows.1 |
| Repository commit | 973a580df32b5286899ac1521b04e1b0ccbeb707 |
| Config SHA-256 | ebb0ce8984702395dc1afa066f0e4d83767242ab5cedb152b433e3a3d6e19372 |

**Python packages:** `PyYAML` 6.0.4, `liboqs-python` 0.16.0.2, `matplotlib` 3.11.2, `numpy` 2.5.5, `pandas` 3.1.2, `psutil` 7.2.2, `pytest` 9.2.0

**Build warning retained:** liboqs was compiled with MSVC 19.29. The build emitted a warning that liboqs cannot guarantee its optimization barrier on a non-GNUC/Clang toolchain and that generated assembly should be verified. E6 therefore reports functional performance only; it is not a constant-time or side-channel evaluation.

## 3. Protocol descriptor

The signed message is a canonical JSON protocol descriptor with a domain separator (`QPZTA/v1/descriptor\x00`). It contains the server identity, ML-KEM public-key hash, key ID, algorithm identifier, protocol version, validity interval, session ID and challenge ID. The exact definition is in `src/qpriv_zta/canonical.py`.

| Parameter set | Key ID | Descriptor SHA-256 | Descriptor bytes | Public key bytes | Signature bytes | Initial verify |
|---|---|---|---|---|---|---|
| ML-DSA-44 | qpriv-e6-ml-dsa-44-bbd26e04642d4ef5a9417c97795fa7a9 | 8f97295815f30e0a4feb4683732f9332e445c972da41be3b2f4008e632c606c4 | 547 | 1312 | 2420 | yes |
| ML-DSA-65 | qpriv-e6-ml-dsa-65-56844dafb5b74cc08c9c9995d4e9c8a7 | 0e9bd1ea9f284d119333292085e494fd8d210c806cbaf3e400bbc312b4d95979 | 547 | 1952 | 3309 | yes |
| ML-DSA-87 | qpriv-e6-ml-dsa-87-5cde04fadcd84871839699a68789b4fc | 2fe0412957224356db4bd9b6c2e3f113fe83e32a56c8cc0dcd40da808e3f4ed3 | 547 | 2592 | 4627 | yes |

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
| ML-DSA-44 | keygen | 1000 | 1000 | 0 | 0.1991 | 0.4350 | 0.1567 | 2.9989 | 0.2611 | 0.1679 |
| ML-DSA-44 | sign | 1000 | 1000 | 0 | 0.7718 | 2.3700 | 0.2516 | 6.5031 | 0.9771 | 0.7424 |
| ML-DSA-44 | verify | 1000 | 1000 | 0 | 0.4065 | 0.9497 | 0.1576 | 4.7913 | 0.4715 | 0.3179 |
| ML-DSA-65 | keygen | 1000 | 1000 | 0 | 0.6771 | 1.1629 | 0.2884 | 3.7400 | 0.7176 | 0.2949 |
| ML-DSA-65 | sign | 1000 | 1000 | 0 | 1.6177 | 4.8106 | 0.4778 | 15.8185 | 2.0301 | 1.3676 |
| ML-DSA-65 | verify | 1000 | 1000 | 0 | 0.6859 | 1.0373 | 0.2517 | 3.9043 | 0.7129 | 0.2691 |
| ML-DSA-87 | keygen | 1000 | 1000 | 0 | 1.2778 | 2.0013 | 0.6923 | 6.9858 | 1.3492 | 0.4522 |
| ML-DSA-87 | sign | 1000 | 1000 | 0 | 2.0057 | 6.2674 | 0.5400 | 16.3494 | 2.5656 | 1.8814 |
| ML-DSA-87 | verify | 1000 | 1000 | 0 | 0.9641 | 1.4141 | 0.3673 | 5.1377 | 0.9423 | 0.3769 |

Key generation: ML-DSA-44 0.1991 ms, ML-DSA-65 0.6771 ms, ML-DSA-87 1.2778 ms. The lowest median in this run was ML-DSA-44 (0.1991 ms).

Signing: ML-DSA-44 0.7718 ms, ML-DSA-65 1.6177 ms, ML-DSA-87 2.0057 ms. The lowest median in this run was ML-DSA-44 (0.7718 ms).

Verification: ML-DSA-44 0.4065 ms, ML-DSA-65 0.6859 ms, ML-DSA-87 0.9641 ms. The lowest median in this run was ML-DSA-44 (0.4065 ms).

**Batch medians (ms).** This table shows run-to-run stability inside the measurement run.

| Parameter set | Operation | Batch 0 | Batch 1 | Batch 2 | Batch 3 |
|---|---|---|---|---|---|
| ML-DSA-44 | keygen | 0.3022 | 0.2014 | 0.1775 | 0.1945 |
| ML-DSA-44 | sign | 0.7581 | 0.7001 | 0.8092 | 0.8106 |
| ML-DSA-44 | verify | 0.4613 | 0.4010 | 0.3468 | 0.4057 |
| ML-DSA-65 | keygen | 0.8472 | 0.8534 | 0.4931 | 0.5932 |
| ML-DSA-65 | sign | 1.4037 | 1.7101 | 1.7020 | 1.5352 |
| ML-DSA-65 | verify | 0.6791 | 0.6532 | 0.8894 | 0.5359 |
| ML-DSA-87 | keygen | 1.2853 | 1.2523 | 1.2652 | 1.4602 |
| ML-DSA-87 | sign | 2.2484 | 1.8127 | 2.2495 | 1.8871 |
| ML-DSA-87 | verify | 1.0322 | 1.0325 | 0.6693 | 0.9944 |

### Figures

![Median ML-DSA latency](figures/E6_latency_median.png)

![ML-DSA latency distributions](figures/E6_latency_distribution.png)

![ML-DSA object sizes](figures/E6_sizes.png)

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
| ML-DSA-44 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3078 | 0.5062 |
| ML-DSA-44 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3010 | 0.4085 |
| ML-DSA-44 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3003 | 0.4325 |
| ML-DSA-44 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3144 | 0.4911 |
| ML-DSA-44 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4003 | 0.4870 |
| ML-DSA-44 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4667 | 0.7587 |
| ML-DSA-44 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5006 | 0.7731 |
| ML-DSA-44 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4595 | 0.8328 |
| ML-DSA-44 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4469 | 0.6084 |
| ML-DSA-44 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.2993 | 0.3653 |
| ML-DSA-44 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.2723 | 0.4040 |
| ML-DSA-44 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3394 | 0.5239 |
| ML-DSA-44 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3125 | 0.4224 |
| ML-DSA-44 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3031 | 0.3764 |
| ML-DSA-44 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0489 | 0.1478 |
| ML-DSA-44 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0575 | 0.1509 |
| ML-DSA-44 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4419 | 0.7067 |
| ML-DSA-44 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0593 | 0.1052 |
| ML-DSA-44 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.3925 | 0.7427 |
| ML-DSA-44 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0334 | 0.0613 |
| ML-DSA-44 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 0.4627 | 0.8163 |
| ML-DSA-65 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6490 | 0.9270 |
| ML-DSA-65 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7028 | 0.8943 |
| ML-DSA-65 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.5599 | 0.7713 |
| ML-DSA-65 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6924 | 0.8862 |
| ML-DSA-65 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6532 | 0.8724 |
| ML-DSA-65 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6647 | 0.9245 |
| ML-DSA-65 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7127 | 1.6903 |
| ML-DSA-65 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6993 | 1.1241 |
| ML-DSA-65 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8734 | 1.2482 |
| ML-DSA-65 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8607 | 1.1829 |
| ML-DSA-65 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8821 | 1.2482 |
| ML-DSA-65 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8791 | 1.2405 |
| ML-DSA-65 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7908 | 1.0824 |
| ML-DSA-65 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7126 | 0.8739 |
| ML-DSA-65 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0649 | 0.1289 |
| ML-DSA-65 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.1235 | 0.2983 |
| ML-DSA-65 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.4750 | 0.8442 |
| ML-DSA-65 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0622 | 0.1793 |
| ML-DSA-65 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6994 | 0.9418 |
| ML-DSA-65 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0355 | 0.1106 |
| ML-DSA-65 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 0.6878 | 1.0096 |
| ML-DSA-87 | N01_modified_descriptor_protocol | Modified descriptor field: protocol | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0560 | 1.5921 |
| ML-DSA-87 | N02_modified_descriptor_protocol_version | Modified descriptor field: protocol_version | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.7500 | 1.3184 |
| ML-DSA-87 | N03_modified_descriptor_descriptor_type | Modified descriptor field: descriptor_type | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8233 | 1.3025 |
| ML-DSA-87 | N04_modified_descriptor_server_identity | Modified descriptor field: server_identity | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0522 | 1.2889 |
| ML-DSA-87 | N05_modified_descriptor_kem_algorithm | Modified descriptor field: kem_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.9879 | 1.4721 |
| ML-DSA-87 | N06_modified_descriptor_kem_public_key_sha256 | Modified descriptor field: kem_public_key_sha256 | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0697 | 1.6057 |
| ML-DSA-87 | N07_modified_descriptor_key_id | Modified descriptor field: key_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0472 | 1.9796 |
| ML-DSA-87 | N08_modified_descriptor_signature_algorithm | Modified descriptor field: signature_algorithm | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.8235 | 2.7558 |
| ML-DSA-87 | N09_modified_descriptor_not_before | Modified descriptor field: not_before | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6735 | 1.9619 |
| ML-DSA-87 | N10_modified_descriptor_not_after | Modified descriptor field: not_after | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6421 | 0.8316 |
| ML-DSA-87 | N11_modified_descriptor_session_id | Modified descriptor field: session_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6303 | 0.9166 |
| ML-DSA-87 | N12_modified_descriptor_challenge_id | Modified descriptor field: challenge_id | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.6964 | 1.2368 |
| ML-DSA-87 | N13_descriptor_raw_byte | One random bit flipped in canonical descriptor bytes | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.8611 | 1.2946 |
| ML-DSA-87 | N14_signature_bitflip | One random bit flipped in a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0363 | 1.3278 |
| ML-DSA-87 | N15_signature_truncated | Valid signature truncated by one byte | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0555 | 0.1610 |
| ML-DSA-87 | N16_signature_appended | One zero byte appended to a valid signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0690 | 0.1640 |
| ML-DSA-87 | N17_unrelated_key | Valid signature checked with an unrelated public key | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0272 | 1.4437 |
| ML-DSA-87 | N18_empty_signature | Empty signature | 100 | 0 | 100 | 0 | 100 | 0 | yes | 0.0668 | 0.1215 |
| ML-DSA-87 | N19_empty_message | Valid descriptor signature checked against an empty message | 100 | 0 | 100 | 0 | 100 | 0 | yes | 1.0217 | 1.3826 |
| ML-DSA-87 | N20_truncated_public_key | Valid signature checked with a truncated public key | 100 | 0 | 100 | 100 | 100 | 0 | yes | 0.0340 | 0.0922 |
| ML-DSA-87 | P01_valid | Valid descriptor and valid signature | 100 | 100 | 0 | 0 | 100 | 0 | yes | 1.0554 | 1.4411 |

## 7. Failures and integrity checks

No failed measured benchmark trials and no failed verification tests were recorded in this run.

## 8. Interpretation

For every executed parameter set, the measured public-key, secret-key and signature sizes matched the configured FIPS 204 sizes. 
All recorded positive and negative verification trials matched their expected outcome: valid descriptors were accepted, and modified descriptors, modified signatures and unrelated keys were rejected. 
These are functional and performance checks on one software implementation, not a proof of implementation security.

The latency ranking in this run should be read as a property of this Windows machine, this liboqs build and the Python-visible call boundary. It is not a universal ranking of ML-DSA parameter sets, and it is not an end-to-end authentication latency. E6 does not measure TLS, ML-KEM encapsulation, ZKP proving, policy evaluation or device I/O.

The result also does not establish side-channel resistance. The liboqs build warned that its optimization barrier is not guaranteed on MSVC. A constant-time or leakage assessment would require a separate, appropriately controlled experiment.

## 9. Limitations and deviations

- Single machine, single operating-system family, one recorded run; no CPU pinning, isolated core or real-time scheduling.
- Python-visible timing includes ctypes and object allocation; it is not a pure C-call cycle count.
- Garbage collection was disabled during timed loops as configured; this is recorded in the manifest and raw rows.
- CPU frequency scaling, background processes and thermal state were not controlled beyond closing other work.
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
- `results/processed/E6_summary.csv` — latency summary
- `results/processed/E6_summary_by_batch.csv` — per-batch stability
- `results/processed/E6_sizes.csv` — object sizes
- `results/processed/E6_verification_summary.csv` — verification-case summary
- `figures/E6_latency_median.png`, `figures/E6_latency_distribution.png`, `figures/E6_sizes.png`

The run manifest records the config hash, code hashes, library versions, compiler, hardware, OS and raw-data paths. Re-running the harness appends a new `run_id` block to the raw CSVs; it does not edit earlier raw rows.

---

_Generated from measured CSV data by `src/qpriv_zta/experiments/e6_analysis.py`._
