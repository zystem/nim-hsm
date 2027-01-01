# dudect: timing test

Reference, and how to run it. A statistical test that the time of the crypto does not depend on the secret. It is the method of [dudect](https://eprint.iacr.org/2016/1123) (Reparaz, Balasch, Verbauwhede), written again in Nim in `tests/dudect/tdudect.nim`; no code of the C library is used. It complements the check under Valgrind ([constant-time.md](constant-time.md)): Valgrind sees a branch or an address that depends on a secret; this test sees a time that depends on it, whatever the cause (the instructions themselves, the cache, the compiler).

```bash
python3 tools/dudect/run.py --seconds 30 --cases ct-equal
```

For each case the program times one operation with the cycle counter (`rdtsc` with fences on amd64, `cntvct_el0` on arm64) on two classes of input, in a random order: class 0 is one fixed secret, class 1 is a fresh random one. A Welch t-test compares the two sets of times, over the whole set and over ten sets cut at percentiles (as dudect does, because the long tail is noise); the largest |t| counts. **|t| above 10 is a leak and fails the case.** The threshold is never raised to get green.

The program prints one JSON line with how long it really ran and how many measurements each class has; `tools/dudect/run.py` writes JUnit XML (`build/results/tdudect.xml`) and `build/results/dudect-counts.json`, with the hours measured by the programs themselves (never a deadline), and reads the XML back.

## Where it runs

A long run is **never** for a laptop: `.github/workflows/dudect.yml` runs it on GitHub Actions, every case in its own job, once a week (Wednesday 04:23 UTC) and on demand (`workflow_dispatch`, input `seconds`, default 3600 per case). A short run, under half an hour, may be started by hand. `.github/workflows/ci.yml` has a job `dudect-smoke` on every pull request: the self-test, a check that the matrix of the workflow has every case of the program, and 10 seconds of one case with the two controls.

## Controls

Two cases run in every job, and a run in which either does not behave fails, so a test that sees nothing, or sees noise, cannot pass:

- `leaky-equal`: an early-exit comparison. It **must** show a leak (|t| far above 10).
- the null class of `hkdf-sha256` and `ecdsa-sign` (`nullPair` in `tdudect.nim`): the case times a third class, random like class 1, in the same chunks as the other classes, so in the same hour on the same machine, and the program also reports the test of class 1 against class 2 (`null_t_max` in `dudect-counts.json`). It must **not** show a difference. Why it is in the same chunks: `hkdf-sha256` was above 10 in the long runs of 2026-12-23 (t -111, cut 7), 2026-12-28 (+12.4, cut 2), 2026-12-30 (35.5, cut 5), 2026-12-31 (-25.0, cut 7) and the run 53040386399 of 2026-12-31 (-128.6, cut 3, with a clean null class of |t| 1.95 in the same chunks, so the noise of the hour is excluded), while a separate control that ran in another hour (`hkdf-both-random`, |t| 1.8) stayed clean and could not show the noise of the hour of the case. If the null class is above 10 the run fails, says the method is too noisy then, and the result of the case proves nothing. Class 0 has a quarter or a third of the measurements instead of a half.
- the second fixed secret of `hkdf-sha256` (`fixedB`, class 3): two more tests in the same chunks, `ab` (fixed A against fixed B) and `br` (B against random), reported beside `null`. They are for finding the cause, not a verdict: if `ab` is above 10 the time depends on the value of the secret; if `ab` is clean while A against random and B against random are not, the time depends on the repetition of one value (cache, allocator, predictors), not on the value. `dudect-counts.json` also has the model of the processor (`cpu`), because the result of 2026-12-31 was not seen on the laptop (i9-13900HX) and the runner's processor was not recorded before.
- `null`: the same operation on two classes of the same distribution. It must **not** show one. A shared runner is noisy; if this control shows a difference, the run is too noisy to trust and is told so.

## Cases

| Case | Secret (class 0 fixed, class 1 random) | Operation |
|---|---|---|
| `ct-equal` | the compared value | `ctEqual` |
| `hmac-sha256` | the key | `hmac` |
| `hkdf-sha256` | the input key material | `hkdf` |
| `aes-gcm-seal` | the key | `aesGcmSeal` |
| `xchacha20-poly1305-seal` | the key | `xchachaSeal` |
| `p256-public` | the scalar | `p256Public` |
| `p256-ecdh` | the scalar | `p256Mul` |
| `ecdsa-sign` | the private key | `ecdsaSignDer` |
| `mlkem-decaps` | the secret part `dk` of the key: the right one, against one of another key (the ciphertext and the public part are the same, so the match and the implicit rejection are timed against each other) | `mlkemDecaps` |
| `mlkem-keygen` | the seed | `mlkemKeyFromSeed`: **known difference**, see below |

## Known difference

`mlkem-keygen` shows |t| of about 200 on every run. The public matrix is sampled from `rho`, the first half of the hash of the seed, by rejection sampling, so the time follows `rho`, which is published in the encapsulation key. The case passes only while it shows this difference (see [tools/dudect/known.json](../tools/dudect/known.json)); an entry that no longer shows it fails the run, so the list cannot go stale. What this case does **not** test is any dependence on the rest of the seed. The same finding is dropped, with its reason, in the Valgrind check.

## Runs

A local run of 2026-12-17 on amd64 (13th Gen Intel Core i9-13900HX, gcc, 45 seconds per case) is in STATUS.md: no case above |t| 2.2 except the known difference, the controls as they must be (`leaky-equal` 22695, `null` 0.58). The long run on GitHub Actions has **not run yet**: its result, the hours it measured and any case above 10 are to be written here after its first run.

## Not covered

- Only the crypto wrappers, as in the Valgrind check; not the Nim code of the service.
- Fixed against random finds what depends on the secret as a whole; a leak that depends on one bit of the secret and is small can need much longer than an hour. The numbers of measurements are in the JSON.
- arm64 not run.
- `aesGcmOpen` and `xchachaOpen` are not timed: their time with a wrong tag is expected to be the same, but the verdict is public by design and they were not measured here.
