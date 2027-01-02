# Changelog

All notable changes to nim-hsm. The format follows [Keep a Changelog](https://keepachangelog.com/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added (dudect)
- `hkdf-sha256` times a third class, random like class 1, in the same chunks (`nullPair`), and its test of class 1 against class 2 is the control of the same hour; above 10 it fails the run ("too noisy") and the result of the case proves nothing. It replaces the control `hkdf-both-random` of the same changelog entry, which ran in another hour. Why: `hkdf-sha256` was above 10 in the long runs of 2026-12-23, 12-28, 12-30 and 12-31 with a changing sign and cut, and `hkdf-both-random` of 2026-12-31 was clean (|t| 1.8). The threshold and the other cases are not changed. Run here: `run.py selftest`, `check-matrix`, nph, 20 s of the case (|t| 0.89, null class 1.45, all ok). Not run: the long run with the null class on GitHub.
- `hkdf-sha256` also times a second fixed secret (class 3) in the same chunks, with the tests `ab` (A against B) and `br` (B against random) reported as information; `ecdsa-sign` gets the null class as well; `dudect-counts.json` records the processor model (`cpu`). Why: run 53040386399 (2026-12-31) had `hkdf-sha256` at |t| -128.6 (cut 3) with the null class clean (1.95), so the noise of the hour is excluded and the cause (the value of the secret, or the repetition of one value) is open; `ecdsa-sign` was 15.1 there (cut 1, raw 0.21). The threshold and the verdicts are not changed. Run here: `run.py selftest`, `check-matrix`, nph, 20 s of both cases (hkdf-sha256 |t| 2.56, null 1.81, ab 2.01, br 1.49; ecdsa-sign 2.47, null 2.48). Not run: the long run with these classes on GitHub.

### Added (static analysis)
- `nim-analyzer.yml` uses the shared workflow of zystem/ci v0.1.8 (commit `bb65fd5`, signed tag) with `nimble-deps: true`: the nimble packages are installed by `nimble install --depsOnly` in the Nim image of nim-pkg, and `tools/analyzer_deps.py` is removed. **Risk, open:** `nim_hsm.nimble` has `>=` versions, so the analyzer sees the newest packages of the day, not the pinned ones of `tools/release/pins.json` that the release build uses (the same today: yaml 2.3.0, bearssl_tls 0.3.23, bearssl 0.3.1.4, compared by the zystem/ci session on 2027-01-02); after a new upstream release they can differ until the `.nimble` versions are exact. Not run here: the workflow on GitHub (the first run is this pull request's own).
- The check `nim-analyzer.yml` (the shared workflow of zystem/ci v0.1.5, nim-analyzer image 0.3.2) runs on `src/nimhsm.nim` on every pull request and every push to `main`; the packages come from `tools/analyzer_deps.py` (the pinned sources of `pins.json`). The first run on GitHub (2026-12-29) found 21 warnings (NA008 empty-except 18, NA011 resource-leak 2, NA014 unchecked-result 1) and 4 notes (NA006); all 21 are mended in the code, none is switched off: an error that was dropped is now written to stderr, returned or skipped on purpose, the two sockets of `cli.nim` are closed in `finally`, and the reply of the admin socket is checked for a short write. By hand with 0.3.1 after the change: 0 warnings but the 4 NA006 (notes in 0.3.2). `release.py test` passed, 80 cases. It is a required check of `main` since 2026-12-30 (`nim-analyzer / nim-analyzer`, 10 required checks in all, read back from the branch protection); it was green on the 12 checks of the pull request after the change.

### Changed (fuzzing)
- The weekly long fuzz run is on CiNim (`fuzz-nim-nim-hsm-weekly`, six targets of 1800 s; its first run on 2026-12-27 is reported passed, 0 failures, corpus 4 497 to 5 475 files; not read from the JUnit file here). It ran on Buildbot first (build 1 on 2026-12-21 passed); Buildbot was removed on 2026-12-27. `fuzz-long.yml` has no schedule and stays as a run on demand.

### Added (release keys)
- `docs/allowed_signers`: the public keys that sign release tags (the owner and the second maintainer, so that either can release), the check `git tag -v` in `docs/releasing.md`, and a line in `GOVERNANCE.md`. Checked for the owner's key on `v0.1.0` and `v0.1.1` (2026-12-28); not run for the second maintainer's key.

### Added (style)
- The check `nph.yml` (the shared workflow of zystem/ci v0.1.3): every `.nim` and `.nims` file must be formatted by nph v0.7.0. All 55 files that were not formatted are formatted in one commit (no change of meaning; `release.py test` passed, 80 cases, on 2026-12-27). `nph / nph` is a required check of `main` since 2026-12-28 (it passed on the pull requests #37, #38 and #41 first).

### Changed
- The workflows that every project of zystem has in common are now calls of the shared workflows of [zystem/ci](https://github.com/zystem/ci) (v0.1.2, pinned by commit; moved from v0.1.1 on 2026-12-23): Scorecard (`scorecard.yml`), the short fuzz run of a pull request (`fuzz-pr.yml`, `fuzz-pr-libfuzzer.yml`; it replaces ClusterFuzzLite and `.clusterfuzzlite/`; image `tools/fuzz/Dockerfile`) and the release (`release.yml` calls `release-program.yml`). `release.py` lost `verify`, `notes` and `copy` and no longer makes `SHA256SUMS` in `release`: the shared workflow makes the checksums, the per-file provenance bundles (`<file>.intoto.jsonl`) and an SPDX SBOM. The signer of the signatures of later releases is `zystem/ci/.github/workflows/release-program.yml`; the verify commands are in `docs/install.md`. Not run: the new release workflow (its first run is the next release).
- Dependency updates: Renovate (`renovate.json`) replaces Dependabot, which cannot read the Nim sources: it updates the GitHub Actions (and the zystem/ci hash), the Dockerfile images and, by a custom manager, the tagged sources and images of `tools/release/pins.json`. `.github/dependabot.yml` is removed. `renovate.json` extends the shared Nim preset `github>zystem/renovatebot:nim` (the runner label is kept, so Renovate no longer proposes a new `ubuntu-` runner) and at most 5 pull requests at a time (the schedule `before 6am on monday` was removed on 2026-12-29, so the bot opens its pull requests at once); the rules for `tools/release/pins.json` stay. Not run: the self-hosted Renovate reading this file (the hosted app is still installed until the owner removes it).

### Added
- The Developer Certificate of Origin: `DCO.md`, a sign-off on every commit (`git commit -s`) and the `DCO` check of a pull request (the shared workflow of zystem/ci).

## [0.1.1] - 2026-12-20

### Fixed
- The project's `LICENSE` is in the container image (`/usr/share/doc/nimhsm/LICENSE`) and in the rpm (`/usr/share/licenses/nimhsm/LICENSE`); release 0.1.0 had it only in the archive and, as `copyright`, in the deb. `pkgtest.py` checks it.

## [0.1.0] - 2026-12-20

The first version: hsmgate written again in Nim. It is built to give the same answers as hsmgate (see STATUS.md for what was compared, what was and was not run).

### Added
- The Transit face, the KMS-JSON face (SigV4) and the REST face (OAuth client secret, JWT RS256/PS256), with the sealed formats `ecies2`, `ecies3` and `ecies4`.
- Tokens: `soft` (a key in a file) and `pkcs11` (a card or an HSM through a PKCS#11 module).
- Policy, the audit log (written before the answer goes out, rotation by size, `SIGHUP` to reopen), the admin socket (`/status`, `/unlock`, `/metrics`), metrics.
- Commands `serve`, `check`, `unlock`, `encrypt`, `decrypt`, `ping`, `version`.
- The core of the `ecies5` format (HPKE with ML-KEM-768 and P-256), not used by the service yet.
- Release tooling: a reproducible build in a container from pinned sources, an image, an archive, a deb and an rpm, a bill of materials and checksums (`tools/release/release.py`).

### Added (fuzzing)
- Fuzz targets for the parsers of untrusted input (HTTP/1.1, base64, the sealed-value envelope, the configuration, bearer tokens, the request signature), a seed corpus, ClusterFuzzLite on every pull request and a weekly long run: see [docs/fuzzing.md](docs/fuzzing.md).

### Added (documents)
- CONTRIBUTING.md, GOVERNANCE.md, CODE_OF_CONDUCT.md, and the pages architecture, roadmap, security requirements, threat model, assurance case, building and upgrading under `docs/`; the OpenSSF Best Practices badge in the README.

### Added (fuzzing entry point)
- `tools/fuzz.py`: the one entry point for fuzzing (`--seconds`, `--corpus`, `--crashes`, `--junit`): it builds the targets, divides the seconds, keeps and merges the corpus, replays the saved crashes first, and writes one JUnit case for each target with the seconds it measured; it fails when a target measured less than 90 % of its seconds. The pull request checks and the long run call it. `--cache DIR` is the folder for what can be made again: without `--deps` and `NIMHSM_DEPS` it fetches the pinned sources once into it, the compiler's caches and the merge go there too, and `--corpus` holds the corpus only.

### Added (release)
- The release workflow makes a signed provenance (GitHub artifact attestations, SLSA Build L2) of every file and of the image, ends by verifying what it made (`release.py verify`), takes the text of the release from this file, and can be run by hand as a rehearsal that publishes nothing. `ci.yml` is now callable (`workflow_call`): until now the release workflow could not start.
- The bill of materials also lists what is bundled in the pinned sources: the C sources of BearSSL (a submodule of nim-bearssl) and mlkem-native v2.1.0; `release.py deps` checks both against `tools/release/pins.json`.

### Added (policies)
- docs/security-policies.md: the rules for the project's own secrets, dependencies, static findings and collaborators (what is done and what is not).

### Added (tests)
- `tests/ttlsclient.nim` (7 cases): the TLS client of the commands refuses a server certificate of an untrusted CA, an expired one, one for another name and a self-signed one, with a control that is accepted by the same server; and the probe reports a client certificate that the service refused. The server runs in a thread on a port the kernel chose; the certificates are made with `openssl`.
- The Wycheproof vectors (8242 of them: AES-GCM, XChaCha20-Poly1305, HKDF, HMAC, ECDH and ECDSA on P-256, RSA PKCS#1 and PSS of 2048, 3072 and 4096 bits, ML-KEM-768, HPKE with ML-KEM-768), pinned by commit and hash, in CI: see [docs/wycheproof.md](docs/wycheproof.md).
- A constant-time check of the crypto under Valgrind (TIMECOP / ctgrind): 17 cases, with a control that must be reported: see [docs/constant-time.md](docs/constant-time.md).
- A check that no copy of a secret is left in the memory of the process after an operation (13 cases, with a control that must be found): see [docs/wipe.md](docs/wipe.md).
- A statistical timing test of the crypto (dudect, our own implementation in Nim), with two controls, a short run on every pull request and a weekly long run on GitHub Actions: see [docs/dudect.md](docs/dudect.md).

### Fixed
- `nim-hsm check` (the TLS probe, `tlsProbe`) reported a service as accepting its client certificate when the service had answered with a fatal alert in the same read; it now fails with the alert. The probe also feeds the rest of a long server flight to the engine, as `request` does.

### Changed
- The release build makes 22 compiler warnings errors (`WARNINGS_AS_ERRORS` in `tools/release/release.py`), and the 25 unused imports that it showed are removed.
- The HPKE key schedule of `ecies5` takes the suite as parameters (`hpkeKeySchedule`), so that the Wycheproof vectors of HPKE run through it; the sealed text is unchanged (the tests of `ecies5` pass).
- The Nim compiler comes from the owner's mirror image `ghcr.io/zystem/nim-upstream` by digest, not from a tarball of nim-lang.org. The program built is the same file (SHA-256 checked on the commit `ce28c0b`).

### Fixed (earlier in this version)
- An RSA public key of more than 4096 bits for the bearer tokens was accepted when read and then refused at every request without a reason (BearSSL's limit). It is now refused when it is read, with the reason. Found by the Wycheproof vectors.
- Copies of secrets were left in memory: the text of a soft token's key file (the copy that `strip` made), a second copy of the key after it was loaded, and the point and the shared secret of an ECDH multiplication in the dead stack. All are zeroed now; `wipe` uses `explicit_bzero`, so that the compiler cannot drop it as a dead store. Found by the wipe check.
- `p256Mul` (ECDH) branched on a value derived from the secret scalar; it is now free of branches on it. Found by the constant-time check.
- HKDF returned bytes for an output of more than 255 blocks of the hash; it now refuses. ECDSA verification took signatures in a non-canonical DER encoding (a long-form length, a useless leading zero); it now takes the one DER encoding. The ML-KEM wrappers stopped the process on an input of a wrong length; they now raise an error. All found by the Wycheproof vectors.
- A configuration that was refused for an unknown field under `keys:`, a client's key grant or a token's `keys:` lost a few bytes of memory each time (found by fuzzing). It matters for `SIGHUP` reloads of a bad file; nothing else read the leak.

### Not in this version
- The gRPC face. Packages for arm64. `require_fips`. See SPEC.md, "What will differ".
