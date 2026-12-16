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
python3 tools/fuzz/fuzz.py run --seconds 60
```

It builds the targets into `build/fuzz/`, replays the corpus and the saved crashes, fuzzes 60 seconds each (`--seconds 0` is the replay only), and prints one line for each target:

```
ok    fb64        1846546 runs   31.2 s
FAIL  fconfig       97523 runs   14.4 s  fconfig-leak-1e7ad93389ef83248ed5087b00a9bba6cbb07f61
```

The verdict is the exit code of libFuzzer and the files it leaves (`crash-*`, `leak-*`, `oom-*`, `timeout-*` in `build/fuzz/crash/`), written as JUnit XML to `build/fuzz/fuzz.xml`; the program reads that file back and fails when it is missing or has the wrong number of cases. Leak detection is on. Nothing is suppressed and no time limit was raised.

## Where it runs

| Where | What | File |
|---|---|---|
| every pull request | ClusterFuzzLite, 300 seconds, AddressSanitizer, the code the change touches | `.github/workflows/cflite_pr.yml`, `.clusterfuzzlite/` |
| every pull request and push | replay of the corpus and the saved crashes | job `fuzz-replay` in `.github/workflows/ci.yml` |
| weekly (Sunday 03:47 UTC) and on demand | each target for 3 hours (`seconds` input), in parallel; corpus, crashes and `fuzz.xml` kept 30 days as artifacts | `.github/workflows/fuzz-long.yml` |

## Add a target

1. `fuzz/f<name>.nim`: import `./harness` and the module, then `fuzzEntry(input): ...` with the same entry point the program uses and a check where there is an invariant.
2. A seed corpus in `fuzz/corpus/<name>/`: a few small valid and invalid inputs.
3. Add the target to the matrix of `fuzz-long.yml`.
4. When a crash is found: mend the code, copy the input to `fuzz/corpus/<name>/regress-<what>`, and run `fuzz.py run --seconds 0`.

## What was run

On 2026-12-16 on Ubuntu with clang 18.1.3 and Nim 2.4.0:

- Every target built and ran 30 seconds or more: no crash except in `fconfig`, which found a leak (below).
- `fconfig` found that a refused configuration leaked a copy of a key name when an error was raised inside a tuple constructor (`keys:` of a token, of the file, and of a client). It was mended by reading the value before the tuple is made (`config.nim`), and three inputs are in the corpus as regression tests. After the fix `fconfig` ran 121 seconds (1 056 542 runs) with no finding.
- The ClusterFuzzLite builder image was built from `.clusterfuzzlite/Dockerfile` and its `compile` command made all six targets and their seed corpora; two of them ran for 10 seconds each.

Not run: the workflows on GitHub (`cflite_pr.yml`, `fuzz-long.yml`, `fuzz-replay`); a long run of hours; arm64; the differential kind (a second implementation to compare with).
