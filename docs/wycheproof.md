# Wycheproof vectors

Reference, and how to run them. The vectors of [Wycheproof](https://github.com/C2SP/wycheproof) (JSON only) are run against the crypto that nim-hsm itself uses (the BearSSL wrappers of `src/nimhsm/crypto.nim`, the DER parsing of `peerPoint`, and the RSA check of bearer tokens).

```bash
python3 tools/wycheproof/run.py
```

It downloads the pinned files into `build/wycheproof/` (commit `cb2308fa…` of C2SP/wycheproof, each file checked against the SHA-256 in `tools/wycheproof/pins.json`), builds and runs `tests/wycheproof/twycheproof.nim`, reads its JUnit XML (`build/results/twycheproof.xml`) and counts (`build/results/wycheproof-counts.json`). It ends with, for the run of 2026-12-17 on amd64 (the run of 2026-12-16 had 18 cases and 4060 vectors):

```
38 cases, failed: none
vectors: 8242; valid accepted 2346, invalid refused 1885, acceptable accepted 4 / refused 231, skipped 3776, failed 0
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
| RSA PKCS#1 v1.5 and PSS, 2048, 3072 and 4096 bits, SHA-256 (bearer tokens RS256, PS256) | `rsa_signature_{2048,3072,4096}_sha256`, `rsa_pss_{2048,3072,4096}_sha256_mgf1_32` | `rsaFromSpki`, `rsaVerify` |
| RSA of 8192 bits (above the limit of BearSSL) and signatures made with SHA-384 or SHA-512, ECDSA P-256 made with SHA-512 | `rsa_signature_8192_sha256`, `rsa_signature_*_sha{384,512}`, `rsa_pss_*_sha{384,512}_*`, `ecdsa_secp256r1_sha512{,_p1363}` | the same functions: every vector must be **refused** (the program offers SHA-256 only); counted as skipped, with this reason |
| HPKE (RFC 9180 base mode) with the ML-KEM-768 KEM (id 0x0041), HKDF-SHA256, AES-128-GCM | `hpke_mlkem768_decrypt`, `…_encap` | `hpkeKeySchedule` of `ecies5`, `mlkemDecaps`, `mlkemEncaps`, `mlkemCheckPublic`, `aesGcmOpen`, `aesGcmSeal` |
| ML-KEM-768 | `mlkem_768`, `…_encaps`, `…_keygen_seed`, `…_semi_expanded_decaps` | `mlkemKeyFromSeed`, `mlkemEncaps`, `mlkemDecaps`, `mlkemCheckPublic` |

`valid` must succeed, `invalid` must be refused. An `acceptable` vector needs a decision for each of its flags (the tables in `twycheproof.nim`, each with its reason); a flag with no decision, or a result that differs from the decision, fails the run.

## Decisions on `acceptable` vectors

- **ECDH, every flag**: refuse. The program takes only the DER SubjectPublicKeyInfo of an uncompressed P-256 point with the named curve, or a raw uncompressed point. 230 of the SPKI vectors and 1 of the raw ones are refused for this reason.
- **RSA PKCS#1, `MissingNull`**: accept. BearSSL takes a DigestInfo without the NULL parameter; the padding and the hash are still checked in full, so nothing can be forged.
- **HPKE, `LongInfo`**: accept. An `info` of 1024 bytes: HKDF has no limit that this length reaches, and the program does not impose one.

## Skipped vectors (3776 of 8242)

| Where | Count | Reason |
|---|---|---|
| AES-GCM | 119 | a nonce of another size than 96 bits: the program seals with 96 bits only |
| XChaCha20-Poly1305 | 9 | a nonce of another size than 192 bits |
| HMAC, each of three hashes | 87 each | a truncated tag: the program compares the whole tag |
| RSA 8192 bits | 258 | a key above 4096 bits: refused by the program when it reads the key (BearSSL's limit); the verification refuses it too, and the run checks that no vector is accepted |
| RS256 against signatures made with SHA-384 and SHA-512 (six files) | 1554 | the program verifies SHA-256 only; each signature is refused, as the run checks (the vectors of the flag `WrongHash` are valid SHA-256 signatures and are taken, as they must be) |
| PS256 against signatures made with SHA-384 and SHA-512 (four files) | 638 | the same |
| ECDSA P-256 made with SHA-512, DER and r‖s | 886 | the program offers ECDSA_SHA_256 only; each signature is refused, as the run checks |
| HPKE with ChaCha20-Poly1305 | 44 | the program has XChaCha20-Poly1305, not the 12-byte-nonce AEAD |
| HPKE sequences | 7 | the program seals one message for each encapsulation (sequence number 0): it has no sequence logic; the single-shot cases run the first message |

A skipped vector of the "refused" files is still tested: it must be refused, and the run fails when one is taken. Nothing else is skipped without a count: Nothing is skipped to get green: a skipped vector is counted with its reason in the counts file.

## What the run found, and what was changed

On the first run, five groups of vectors failed. Each is mended in the code and has its test in `tests/tcrypto.nim`:

- **HKDF** returned bytes for an output larger than 255 blocks of the hash (RFC 5869 forbids it). Now `hkdf` raises `ValueError`.
- **ECDSA** verification accepted signatures with a non-canonical DER encoding (a length in the long form, a useless leading zero in r or s, a missing zero before a large integer): several byte strings for one signature. Now `ecdsaVerifyDer` accepts only the one DER encoding.
- **ML-KEM** wrappers stopped the process with an assertion on an input of a wrong length. Now they raise `ValueError`.

The vectors added on 2026-12-17 showed one more thing, a limit and not a fault: an RSA key of 8192 bits (any above 4096) is refused by every verification (BearSSL's own limit), so a token signed with such a key could never be accepted, and nothing said why. The program now refuses such a key when it reads it, with the reason (`RsaMaxBits` in `jwt.nim`, a test in `tests/tcrypto.nim`; written in SPEC.md under "What will differ").

The HPKE vectors are of the KEM 0x0041 (ML-KEM-768 alone) and AES-128-GCM; the program's own suite is the hybrid KEM 0x0050 with AES-256-GCM, for which there are no vectors. So what runs is the code they share: the key schedule (`hpkeKeySchedule`, made to take the suite as parameters), the ML-KEM wrappers and AES-GCM. **The combiner of the hybrid KEM (`kemSharedSecret`) has no vector and is only tested against Go's `crypto/hpke`** (`tests/tecies5.nim` and `tools/cross-ecies5.py`, both ways; re-run on 2026-12-17 after the key schedule was made parametric).

## Not done yet

The constant-time check under Valgrind is done (see [constant-time.md](constant-time.md)); the timing test is in [dudect.md](dudect.md) and the wipe check in [wipe.md](wipe.md). Not run: ECDSA and ECDH on P-384 and P-521, ECDH in the PEM and WebCrypto forms, and RSA PSS "params" files (keys with explicit parameters): the program offers none of them (P-256 only, `rsaEncryption` keys only), so a test would only repeat that it refuses them. The PKCS#11 mechanisms were not run against a software token with these vectors. The Ed25519 and X25519 vectors do not apply (the program has no such keys).
