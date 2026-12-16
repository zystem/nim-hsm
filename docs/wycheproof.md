# Wycheproof vectors

Reference, and how to run them. The vectors of [Wycheproof](https://github.com/C2SP/wycheproof) (JSON only) are run against the crypto that nim-hsm itself uses (the BearSSL wrappers of `src/nimhsm/crypto.nim`, the DER parsing of `peerPoint`, and the RSA check of bearer tokens).

```bash
python3 tools/wycheproof/run.py
```

It downloads the pinned files into `build/wycheproof/` (commit `cb2308fa…` of C2SP/wycheproof, each file checked against the SHA-256 in `tools/wycheproof/pins.json`), builds and runs `tests/wycheproof/twycheproof.nim`, reads its JUnit XML (`build/results/twycheproof.xml`) and counts (`build/results/wycheproof-counts.json`). It ends with, for the run of 2026-12-16 on amd64:

```
18 cases, failed: none
vectors: 4060; valid accepted 2180, invalid refused 1259, acceptable accepted 1 / refused 231, skipped 389, failed 0
```

## What is run

| Case | Vectors | Through |
|---|---|---|
| AES-GCM (96-bit nonce, 16-byte tag) | `aes_gcm` | `aesGcmOpen`, `aesGcmSeal` |
| XChaCha20-Poly1305 | `xchacha20_poly1305` | `xchachaOpen`, `xchachaSeal` |
| HKDF SHA-256, 384, 512 | `hkdf_sha*` | `hkdf` |
| HMAC SHA-256, 384, 512 (whole tag) | `hmac_sha*` | `hmac`, `ctEqual` |
| ECDH P-256, SubjectPublicKeyInfo and raw point | `ecdh_secp256r1`, `ecdh_secp256r1_ecpoint` | `peerPoint` (KMS-JSON face), `p256Mul` |
| ECDSA P-256 SHA-256, DER and r‖s | `ecdsa_secp256r1_sha256`, `…_p1363` | `ecdsaVerifyDer`, `rawToDer` |
| RSA PKCS#1 v1.5 and PSS, 2048-bit, SHA-256 (bearer tokens RS256, PS256) | `rsa_signature_2048_sha256`, `rsa_pss_2048_sha256_mgf1_32` | `rsaFromSpki`, `rsaVerify` |
| ML-KEM-768 | `mlkem_768`, `…_encaps`, `…_keygen_seed`, `…_semi_expanded_decaps` | `mlkemKeyFromSeed`, `mlkemEncaps`, `mlkemDecaps`, `mlkemCheckPublic` |

`valid` must succeed, `invalid` must be refused. An `acceptable` vector needs a decision for each of its flags (the tables in `twycheproof.nim`, each with its reason); a flag with no decision, or a result that differs from the decision, fails the run.

## Decisions on `acceptable` vectors

- **ECDH, every flag**: refuse. The program takes only the DER SubjectPublicKeyInfo of an uncompressed P-256 point with the named curve, or a raw uncompressed point. 230 of the SPKI vectors and 1 of the raw ones are refused for this reason.
- **RSA PKCS#1, `MissingNull`**: accept. BearSSL takes a DigestInfo without the NULL parameter; the padding and the hash are still checked in full, so nothing can be forged.

## Skipped vectors (389 of 4060)

| Where | Count | Reason |
|---|---|---|
| AES-GCM | 119 | a nonce of another size than 96 bits: the program seals with 96 bits only |
| XChaCha20-Poly1305 | 9 | a nonce of another size than 192 bits |
| HMAC, each of three hashes | 87 each | a truncated tag: the program compares the whole tag |

Nothing is skipped to get green: a skipped vector is counted with its reason in the counts file.

## What the run found, and what was changed

On the first run, five groups of vectors failed. Each is mended in the code and has its test in `tests/tcrypto.nim`:

- **HKDF** returned bytes for an output larger than 255 blocks of the hash (RFC 5869 forbids it). Now `hkdf` raises `ValueError`.
- **ECDSA** verification accepted signatures with a non-canonical DER encoding (a length in the long form, a useless leading zero in r or s, a missing zero before a large integer): several byte strings for one signature. Now `ecdsaVerifyDer` accepts only the one DER encoding.
- **ML-KEM** wrappers stopped the process with an assertion on an input of a wrong length. Now they raise `ValueError`.

## Not done yet

The constant-time check under Valgrind is done (see [constant-time.md](constant-time.md)); dudect is the next part of the rule (the wipe check is done: [wipe.md](wipe.md)); see STATUS.md. RSA vectors of other sizes and hashes, ECDSA over SHA-384 and SHA-512, and the `ecies5` HPKE vectors (`hpke_mlkem768_*`) are not run. The PKCS#11 mechanisms were not run against a software token with these vectors.
