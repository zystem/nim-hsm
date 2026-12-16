# Constant-time check (TIMECOP / ctgrind)

Reference, and how to run it. It tests that the crypto nim-hsm uses does not branch on a secret and does not index memory by a secret. It does not measure time: that is the statistical test (dudect), which is not done yet (see "Not done yet").

```bash
python3 tools/ctgrind/run.py
```

Valgrind (memcheck) must be installed; without it the run stops and says so, it never passes. The program `tests/ctgrind/tctgrind.nim` takes one case, marks the secret input of that operation as undefined for Valgrind, and runs the operation. Valgrind reports "Conditional jump or move depends on uninitialised value(s)" or "Use of uninitialised value" when a branch or an address depends on the secret. The runner reads Valgrind's XML (not its text) and writes JUnit XML to `build/results/tctgrind.xml` and the counts to `build/results/ctgrind-counts.json`. The program is built with `-d:release` as the release is, so a compiler that turns a constant-time code into a branch is seen.

For the run of 2026-12-17 on amd64 (gcc, Valgrind 3.22.0) it ends with:

```
17 cases; dropped by known.json: {0: 4, 1: 4, 2: 4, 3: 27}; failed: none
```

## What is run

A secret is marked unknown; everything else is public.

| Case | Secret | Operation |
|---|---|---|
| `leaky-equal` | one side | **control**: an early-exit comparison. It must be reported; if it is not, the run fails |
| `ct-equal` | one side | `ctEqual` (MACs, signatures, tokens) |
| `sha256` | the message | `sha256` |
| `hmac-sha256-key`, `-sha384-key`, `-sha512-key`, `hmac-sha256-message` | the key, or the message | `hmac` |
| `hkdf-sha256-ikm`, `hkdf-sha384-ikm` | the input key material | `hkdf` |
| `aes-gcm-seal`, `xchacha20-poly1305-seal` | the key and the plaintext | `aesGcmSeal`, `xchachaSeal` (including the Nim code of HChaCha20) |
| `p256-public` | the scalar | `p256Public` |
| `p256-ecdh`, `p256-ecdh-raw` | the scalar | `p256Mul` and BearSSL's `mul` itself |
| `ecdsa-sign` | the private key | `ecdsaSignDer` |
| `mlkem-keygen` | the seed | `mlkemKeyFromSeed` |
| `mlkem-decaps` | the secret part of the key (`dk` and `z`; the encapsulation key and its hash in it are public) | `mlkemDecaps` |

## Findings that are dropped, and why

A finding is dropped only by an entry of [tools/ctgrind/known.json](../tools/ctgrind/known.json): the case, the kind of report and the innermost function must all match, and the entry says why the branch is public by design. The run prints how many each entry dropped (this run: 4, 4, 4 and 27). An entry that dropped nothing makes the run fail, so a list that went stale cannot hide a new fault. These are not Valgrind suppressions; `python3 tools/ctgrind/run.py selftest` tests the reading of the XML, the list and the control.

| Entry | Why it is public |
|---|---|
| `ecdsa-sign` in `br_ecdsa_i31_sign_raw` | the validity of the key and the rejection loop of RFC 6979 (a candidate of probability about 2^-128 is refused) |
| `ecdsa-sign` in `br_i31_rshift` | the number of 31-bit limbs of a nonce candidate: differs only when the whole top limb is zero, probability 2^-31 |
| `ecdsa-sign` in `asn1_int_length` | the length of r and s in the DER encoding; r and s are the output |
| `mlkem-keygen` in `mlk_rej_uniform_c` | the public matrix is sampled from `rho`, which is published in the encapsulation key |

## What it found

- `p256Mul` branched on the result of BearSSL's multiplication, which Valgrind sees as derived from the scalar. It now computes the result without a branch (the X coordinate is masked to zero when the point is not valid) and returns the flag after. The Wycheproof run and the tests are unchanged.
- Marking the whole ML-KEM secret key as unknown reported the check of the key's own hash and the sampling of the public matrix; the key is `dk` ‖ `ek` ‖ `H(ek)` ‖ `z`, of which only `dk` and `z` are secret. The case marks only those.
- Changing `ctEqual` to an early-exit comparison (a trial, not kept) makes `ct-equal` fail with the line of the branch.

## Not tested, and why

- `aesGcmOpen` and `xchachaOpen` with a secret key: they branch on whether the tag matches. That verdict is the output (the caller learns "refused"), so Valgrind cannot tell it from a leak. The comparison itself is the code of `ctEqual`'s kind (`diff = diff or …`, one branch after the loop). Not run.
- The program as a whole (the Nim code of the service). Only the crypto wrappers are run.
- amd64 only. arm64 not run.

## Not done yet

- **dudect** (a statistical test of the timing of two input classes, hours of run): to be run on GitHub Actions or Buildbot, never on a laptop. Not started.
- The test that keys are wiped after use is done: see [wipe.md](wipe.md).
