# Fuzzing

How-to and reference. The parsers that read bytes nobody on our side controls have a fuzz target each, with a seed corpus. Every fault found is mended in the code and its input stays in the corpus as a regression test.

## What is fuzzed

| Target | Parser | Invariant checked |
|---|---|---|
| `fhttp1` | HTTP/1.1 request reader (`http1.nim`) | what it says it consumed is inside the input; the consumed prefix parses again to the same method, path and body |
| `fb64` | base64 reader (`b64.nim`) | what it accepts, written again and read again, gives the same bytes |
| `fecies` | sealed-value envelope (`ecies.nim`) and hex | an accepted envelope has a 65-byte point and a body that holds a nonce and a tag |
| `fconfig` | YAML and configuration (`yamltree.nim`, `config.nim`) | the only way to refuse is a `ConfigError`; no other exception, no leak |
| `fjwt` | bearer token reader (`jwt.nim`) | nothing is accepted under a fixed key |
| `fsigv4` | request signature check (`sigv4.nim`) | nothing is accepted under a fixed secret |

Not fuzzed yet: the JSON bodies of the faces (`transit.nim`, `kmsjson.nim`, `kmsrest.nim`, they need a whole service behind them), the `ecies5` envelope, and what comes back from a PKCS#11 module (`p11api.nim`, `pkcs11tok.nim`). `fjwt` and `fsigv4` are the weak form for the success path: they do not check that a valid token or signature is accepted (the tests do).

## Run them

Needs clang with libFuzzer (clang 18 was used), Nim 2.4.0 and the pinned dependencies (`tools/release/release.py toolchain DIR` and `deps DIR` make the pinned ones; without `--nim`/`--deps` the Nim on the `PATH` and the packages in `~/.nimble` are used).

```bash
python3 -I tools/fuzz.py --seconds 60 --corpus build/fuzz/corpus --crashes build/fuzz/crash --cache build/fuzz/cache --junit build/fuzz/fuzz.xml
```

This is the one entry point that every runner calls the same way (the pull request checks, the long run, a person; CiNim uses it too; Buildbot did until it was removed on 2026-12-27). It builds the targets into `build/fuzz/`, divides the seconds equally among them, and for each target:

1. seeds `--corpus DIR/<target>/` from `fuzz/corpus/<name>/` when that folder is empty (the corpus outlives the run);
2. replays the corpus and every saved crash of `--crashes DIR/<target>/` (a mended crash stays mended);
3. fuzzes its share of the seconds;
4. merges the corpus (`-merge=1`) so that it does not grow without end.

`--seconds 0` is the replay only. It prints one line for each target:

```
ok    fb64          868231 execs    21.5 of 20 s, corpus 89 files
```

The JUnit file has one case for each target with the properties `seconds_requested`, `seconds_measured`, `execs` and `corpus_files`. The exit code is 0 only when no target failed and each one measured at least 90 % of its seconds (its own fuzzing time). Before the run it stops when `vm.mmap_rnd_bits` is above 28; where the value cannot be read, the file says `unreadable`. The script needs no network and no token while it fuzzes. The Nim compiler comes from `--nim` or the `PATH`; the pinned sources from `--deps` or `NIMHSM_DEPS`, and when neither is given the script fetches them once (`release.py deps`: git and the network, before any fuzzing) into `--cache/deps/<hash of pins.json>`. `--cache DIR` is the folder the runner gives for what can be made again (the pinned sources, the compiler's caches, the merge): it outlives the run but may be wiped at any time, which only makes the next run slower. Without the flag it is `build/fuzz/cache` of the checkout. `--corpus` holds the corpus only.

The verdict is the exit code of libFuzzer and the files it leaves (`crash-*`, `leak-*`, `oom-*`, `timeout-*` in `build/fuzz/crash/`), written as JUnit XML to `build/fuzz/fuzz.xml`; the program reads that file back and fails when it is missing or has the wrong number of cases. Leak detection is on. Nothing is suppressed and no time limit was raised.

## Where it runs

| Where | What | File |
|---|---|---|
| every pull request | the shared workflow `fuzz-pr-libfuzzer.yml` of zystem/ci: `tools/fuzz.py --seconds 300 --cache` in the image of `tools/fuzz/Dockerfile` (clang 18, the pinned Nim); the seed corpus and the saved crashes are replayed, a target that measured less than 90 % of its seconds fails | `.github/workflows/fuzz-pr.yml`, `tools/fuzz/Dockerfile` |
| every pull request and push | replay of the corpus and the saved crashes (`tools/fuzz.py --seconds 0`) | job `fuzz-replay` in `.github/workflows/ci.yml` |
| weekly (Saturday 06:00 UTC) | the trigger `fuzz-nim-nim-hsm-weekly` of [CiNim](https://github.com/zystem/CiNim): `tools/fuzz.py --seconds 10800 --corpus … --crashes … --cache … --junit …`, six targets of 1800 seconds; the corpus is kept between runs (the owner's rule of 2026-12-20, and a copy of the 4 497-file corpus of 2026-12-23 is in the owner's S3); the results are JUnit XML and the run folder. It is the only weekly schedule: Buildbot, which ran the first run, was removed on 2026-12-27 | CiNim (the trigger above) |
| on demand | each target for 3 hours (`seconds` input), in parallel, from the seed corpus each time (no corpus is kept); corpus, crashes and `fuzz.xml` kept 30 days as artifacts. The weekly schedule of this workflow was removed on 2026-12-21, after the first Buildbot run passed (Buildbot itself was removed on 2026-12-27) | `.github/workflows/fuzz-long.yml` |

## Add a target

1. `fuzz/f<name>.nim`: import `./harness` and the module, then `fuzzEntry(input): ...` with the same entry point the program uses and a check where there is an invariant.
2. A seed corpus in `fuzz/corpus/<name>/`: a few small valid and invalid inputs.
3. Add the target to the matrix of `fuzz-long.yml`.
4. When a crash is found: mend the code, copy the input to `fuzz/corpus/<name>/regress-<what>`, and run the replay (`--seconds 0`).

## What was run

On 2026-12-16 on Ubuntu with clang 18.1.3 and Nim 2.4.0:

- Every target built and ran 30 seconds or more: no crash except in `fconfig`, which found a leak (below).
- `fconfig` found that a refused configuration leaked a copy of a key name when an error was raised inside a tuple constructor (`keys:` of a token, of the file, and of a client). It was mended by reading the value before the tuple is made (`config.nim`), and three inputs are in the corpus as regression tests. After the fix `fconfig` ran 121 seconds (1 056 542 runs) with no finding.
- (Until 2026-12-21 the pull request run was ClusterFuzzLite, which cannot call `tools/fuzz.py`; it was removed with `.clusterfuzzlite/`.)

On 2026-12-20, `tools/fuzz.py --seconds 120` on this machine (amd64, clang 18, the pinned compiler and sources): six targets, 20 seconds each (measured 21.1 to 21.5), 0 failures, exit 0; the corpus grew in `--corpus` and was merged; a second run with `--seconds 0` replayed it (exit 0). The rule of 90 % was checked on the function that decides it (17.9 s of 20 s is refused), not by a run that fell short.

On 2026-12-21, the first run on Buildbot (builder `fuzz-nim-hsm`, build 1, 04:18-05:23 UTC, with `--cache`; read from its JUnit file): 6 targets of 600 seconds requested (measured 601.4 to 601.9), no failure, error or skip, 0 crash files, 27 044 765 executions, 4 497 corpus files. This was the only run on Buildbot: the weekly schedule there was taken off on 2026-12-24 and the whole Buildbot was removed on 2026-12-27 by the owner.

On 2026-12-27, the first weekly run on CiNim (run `s1_1k3gdckcbwf`, trigger `fuzz-nim-nim-hsm-weekly`, ended 08:09 UTC), as reported by the CiNim session: 6 targets of 1800 seconds requested (measured 1801 to 1802), 0 failures, about 80 million executions, the corpus restored with 4 497 files and saved with 5 475. Not read by this repository's session from the JUnit file: the numbers are the report's.

On 2026-12-21 the image of `tools/fuzz/Dockerfile` was built and `python3 -I tools/fuzz.py --seconds 20 --corpus … --crashes … --cache … --junit …` was run in it with the repository mounted at `/src` as the shared workflow does: six targets, 0 problems, exit 0.

Not run: the workflows on GitHub (`fuzz-long.yml` after the change); the JUnit file of the CiNim weekly run read here (only its report was); the saved crashes of a failing weekly run reaching the repository by a pull request; arm64; the differential kind (a second implementation to compare with).
