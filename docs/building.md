# Building nim-hsm from source

How-to. For the plain build in a clone of the repository, and for the build that the release is made from. The long form (what is pinned, how a release is made and checked) is [releasing.md](releasing.md).

## A build on your machine (for development)

You need Nim 2.4.0 (or a compatible 2.x), a C compiler (gcc), and the Nim packages `bearssl`, `bearssl_tls` and `yaml` (`nimble install`; `config.nims` also finds copies in `~/.nimble/pkgs2`). The binary is `nimhsm`:

```bash
nim c -d:release src/nimhsm.nim
```

A plain build is not stripped (add `--debugger:native` for line numbers in a trace); only the release build strips the binary. The compiler is chosen with `--cc:` and `--gcc.exe:`, and a distribution adds its flags with `--passC:` and `--passL:`. There is one Nim project and no recursive makefiles.

```bash
python3 tools/run-tests.py
```

It builds and runs every program of `tests/` and reads the JUnit XML each wrote; it ends with a line such as `73 cases`.

## The build of the release (pinned)

`tools/release/release.py` builds from the sources named in `tools/release/pins.json`, each by a hash or a commit, in a container, with fixed flags (position independent, `relro` and `now`, stripped, no build id, no build path):

```bash
python3 tools/release/release.py pins                 # the Dockerfiles and pins.json name the same compiler image
python3 tools/release/release.py toolchain build/nim  # the pinned compiler, copied out of its image
python3 tools/release/release.py deps build/deps      # the pinned dependencies (git, checked by commit)
python3 tools/release/release.py test                 # the unit tests with them
python3 tools/release/release.py repro                # the program built twice from nothing: one SHA-256
```

The build also **fails on a compiler warning**: `WARNINGS_AS_ERRORS` in `tools/release/release.py` lists the warnings (by the compiler's names) that are errors in every build. Nim has no switch for all warnings, so a new warning of a compiler update that is not in the list is only shown, and has to be added to the list by hand. The program builds with none on 2026-12-17 (Nim 2.4.0, amd64).

The build is **repeatable**: the same source built twice gives one file (the CI job `reproducible` checks it on every change; the SHA-256 of version 0.1.0 at the commit `ce28c0b` is `44d15dd4f3df9125958fec51248e631f3771c92fc7fe0f75307c85b16a0be4c5`).

## Quick start for a developer

1. Clone, install the packages above, run `python3 tools/run-tests.py`.
2. Change the code; add a test that fails without the change ([CONTRIBUTING.md](../CONTRIBUTING.md)).
3. For a parser, `python3 -I tools/fuzz.py --seconds 0 --corpus build/fuzz/corpus --crashes build/fuzz/crash --cache build/fuzz/cache --junit build/fuzz/fuzz.xml`.

What was run, on 2026-12-17 on amd64: the unit tests on Ubuntu 24.04 (locally and in CI), the pinned build and the `repro` check in CI (the release container is Debian 12). Not run: other architectures; `nim c -d:release src/nimhsm.nim` by hand on a machine with no `~/.nimble` packages.
