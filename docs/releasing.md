# Building and releasing nim-hsm

How-to for the maintainer. Every step is `tools/release/release.py` (Python, no shell); the Dockerfile and the workflows only call it. `python3 tools/release/release.py -h` lists the commands.

## What a build is made of

`tools/release/pins.json` names everything the program is built from, each by a hash or a commit:

| What | Pin |
|---|---|
| Nim compiler | 2.4.0, from the image `ghcr.io/zystem/nim-upstream` (the owner's mirror of the official image), pinned by digest in `pins.json` and in the `FROM … AS nim` line of each Dockerfile; `release.py pins` checks that they agree |
| `bearssl_tls` | tag `v0.3.4`, commit `202d7c9e38d6…` |
| `bearssl` | commit `ce8ff94f2482…` (and its submodule `csources`, by the commit the tree names) |
| `yaml` (NimYAML) | tag `v2.2.0`, commit `9e43c0ab2638…` |
| `nfpm` (deb and rpm) | 2.49.2, the SHA-256 of the tarball |
| bundled sources (in the bill of materials) | the BearSSL C sources (submodule `csources` of nim-bearssl, commit `0348a9e4d9ba…`) and mlkem-native v2.1.0 (commit `4d69d6b0358e…`, a copy inside BearSSL); `release.py deps` checks both against `pins.json` |
| build and final images | `debian:bookworm-slim` and `distroless/base-debian12`, by digest |

A source is fetched by commit and the commit is checked after the fetch; a download is checked by SHA-256. A mismatch stops the build. To take a newer dependency, change the pin in the same change as the code that needs it and run the tests.

The program is built in the container of the `Dockerfile` (Debian 12, gcc from its repository): the same flags every time, no build folder in the program (`-ffile-prefix-map`), no build id, no stamp of the VCS. The version and the commit come from `-d:nimhsmVersion` and `-d:nimhsmCommit`; a build that was not made for a release says `dev` and `unknown`. The date in the archive, the packages and the bill of materials is the date of the commit, never the time of the build.

## Checks that run on every change

`.github/workflows/ci.yml`:

- `release.py test`: the unit tests with the pinned compiler and sources (JUnit XML in `build/results`).
- `release.py repro`: the program built twice in the container from nothing (`docker build --no-cache`); the two files must have the same SHA-256.

The image copies the stage `binary` that the archive and the packages are made from, so the image and the archive hold one file.

## Make a release

1. Update `CHANGELOG.md` (move the entries from `Unreleased`, put the date) and merge it.
2. Tag the merge commit `vX.Y.Z` and push the tag. The workflow `.github/workflows/release.yml` then runs the checks above and `release.py release --tag vX.Y.Z`, which refuses a tree that is not clean and writes to `dist/`:
   `nimhsm_X.Y.Z_linux_amd64.tar.gz`, `nimhsm_X.Y.Z_amd64.deb`, `nimhsm-X.Y.Z-1.x86_64.rpm`, `nimhsm_X.Y.Z.cdx.json` (the bill of materials) and `SHA256SUMS`.
3. The workflow signs `SHA256SUMS` (cosign, keyless, `SHA256SUMS.sigstore.json`) and makes a signed provenance of every file in it (GitHub artifact attestations, `nimhsm_X.Y.Z.intoto.jsonl`). It builds and pushes `ghcr.io/zystem/nim-hsm:X.Y.Z`, signs the image digest and attests it. Then `release.py verify` checks what it made, as a consumer does (`cosign verify-blob`, and `gh attestation verify` for each file against the bundle that goes into the release, and for the image); a failure fails the release. Last it creates the GitHub release with the files of `dist/` and the section of `CHANGELOG.md` as its text.

The level is SLSA Build L2: the provenance is signed by GitHub and names the workflow and the commit, but the steps of the job are in the same workflow that is attested, so this is not L3.

**A rehearsal that publishes nothing:** run the workflow by hand (Actions, Release, "Run workflow", `publish` left off). It does everything above except the image push, the image attestation and the release, with the version `0.0.0`, and keeps `dist/` as an artifact of the run. (The signature and the attestations of a rehearsal are recorded in the public transparency log, for the name `v0.0.0`.)

To try the same by hand (the tree must be clean, so commit first):

```bash
python3 tools/release/release.py release --tag v0.1.0
python3 tools/release/pkgtest.py dist 0.1.0
```

`pkgtest.py` installs the deb and the rpm in clean containers and writes `build/pkgtest.xml`.

## What was run

On 2026-12-14, with the tree of the branch `packaging` before it was committed:

- The container build, twice from nothing (`--no-cache`): the same SHA-256 (`77caeb68a2b1…`).
- The archive, the deb, the rpm, the bill of materials and `SHA256SUMS` from that file, and `pkgtest.py` on them: 24 cases, 0 failed.
- `release.py test`: 68 cases, 0 failed.

On 2026-12-19, the workflow `release.yml` run by hand on `main` (run 50515057881, `publish` off, version `0.0.0`): the checks of `ci.yml`, two builds from nothing with the same SHA-256, the archive, deb, rpm, bill of materials and sums, the keyless signature of `SHA256SUMS`, the provenance of the files, and `release.py verify`: all passed. The files of that run were downloaded: `sha256sum --check` ok; `gh attestation verify` of the archive with and without the bundle exit 0; `pkgtest.py` on its deb and rpm: 24 cases, 0 failed (Debian 12 and 13, Ubuntu 24.04, Fedora); the program in the deb and in the archive has the same SHA-256 (`018cbda2…`). A scan of the bill of materials with Trivy reported nothing, because it could not read the components (they are named by commit, not by a package): it is **not** a vulnerability scan.

On 2026-12-20, the real release `v0.1.0` (run 50622400362). The first run failed at the image push (`denied`): the package `ghcr.io/zystem/nim-hsm` did not give the repository write access; after the owner added the repository under "Manage Actions access" the job was run again and passed. The release was then checked as a consumer: `sha256sum --check`, `cosign verify-blob` and `gh attestation verify` for the four files, `cosign verify` and `gh attestation verify` for the image digest, `docker run ... version` (`nimhsm 0.1.0`): all exit 0. The tag is signed with the maintainer's SSH key and GitHub reports it as verified.

On 2026-12-20, release `v0.1.1` (run 50681985172, the first run passed): the same checks as for 0.1.0, all exit 0 (sums, `cosign verify-blob`, `gh attestation verify` for four files and for the image digest, signed tag verified by GitHub), and the license file in the archive, the image (`docker export`) and the rpm (`rpm -qL` in Fedora).

Not run: the unit under systemd; arm64; a scan of the packages and the image for vulnerabilities with a tool that reads them. The deb and the rpm are not signed themselves (they are checked by `SHA256SUMS` and the provenance).

## Known limits

- Reproducibility holds for the same pinned images and the same Debian package versions of `gcc` and `libc6-dev`: the packages are not pinned (as in hsmgate); a security update of `gcc` in Debian 12 can change the file. The check in CI shows it when it happens; a release records the SHA-256 in `SHA256SUMS`.
- amd64 only. An arm64 build needs a second pinned toolchain and a runner; not done.
- The program is dynamic (the PKCS#11 module is loaded with `dlopen`), so it needs glibc 2.34 or newer.
