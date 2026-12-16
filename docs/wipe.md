# Wipe check

Reference, and how to run it. It tests that after an operation no copy of a secret is left in the memory of the process: not on the heap, not in the dead part of the stack, not in a freed buffer.

```bash
python3 tools/wipe/run.py
```

For each case, `tests/wipe/twipe.nim` runs in two modes. `needles CASE` prints the secrets of the case (name, hex, how many copies may stay on purpose) in a process of its own, so that nothing of it reaches the next one. `run CASE` does the same work, wipes the buffers that the test itself holds, and stops itself with `SIGSTOP`. The script then reads every readable mapping of the stopped process through `/proc/PID/mem`, counts each secret in it, and kills the process. More copies than allowed is a failure, and the line names the mapping and the offset. The program is built with `-d:release`, as the service is. Results: `build/results/twipe.xml` (JUnit) and `build/results/wipe-counts.json`.

It needs to read the memory of its own child; on Linux that is allowed for a child of the same user (no change of `ptrace_scope`).

For the run of 2026-12-17 on amd64 (gcc) it ends with:

```
13 cases; failed: none
```

## Cases

| Case | Secrets looked for | Through |
|---|---|---|
| `control-leak` | a copy that nobody wipes | **control**: it must be found, or the scanner sees nothing |
| `control-wiped` | a copy wiped by `wipe` | **control**: it must not be found |
| `hkdf` | input key material, output | `hkdf` |
| `hmac-key` | the key | `hmac` |
| `aes-gcm-seal`, `aes-gcm-open`, `xchacha-seal`, `xchacha-open` | the key, the plaintext | the AEAD wrappers |
| `ecdh` | the private key, the shared secret | `p256Mul` |
| `ecdsa-sign` | the private key | `ecdsaSignDer` |
| `mlkem-decaps` | the seed, `dk`, the shared secret | key generation, `mlkemEncaps`, `mlkemDecaps` |
| `ecies-open` | the private key, the plaintext | `seal`, `openSoft` |
| `soft-token-load` | the key as raw bytes (one copy may stay: the token holds it for its life), the key file's text | `newSoftToken` |

## What it found

Before the fixes, the same cases failed:

- the text of a soft token's key file stayed in the heap: `strip` made a copy of it that was not wiped;
- the key stayed in a second copy after it was put into the token's table;
- the shared secret of ECDH, and the point it came from, stayed in the dead stack (a local copy of the result, and the working point).

Mended: `newSoftToken` wipes both, `p256Mul` builds the result in place and zeroes the working point, and `wipe` calls `explicit_bzero` (through `burn`), which the compiler may not drop as a dead store before a `free`. The first runs also showed test mistakes (a temporary buffer of the test, a hex file written by the same process); the cases were changed so that the scanned process makes no copy of its own.

## Not covered

- The service as a whole: the buffers of HTTP, the JSON bodies, the base64 of a request all hold text that can carry a plaintext. Not looked at.
- The PIN path and PKCS#11 (the PIN is wiped in `app.nim`, `admin.nim`, `pkcs11tok.nim`, `cli.nim`; not scanned).
- The secrets that BearSSL keeps inside its own contexts: only the raw secret bytes are searched for, not their bit-sliced or expanded forms (round keys, a hash state). A copy in such a form would not be found.
- A secret that was moved by the kernel (swap, a core file): the service must not be swapped (`mlock`, see SPEC.md); not tested.
- arm64 not run.
