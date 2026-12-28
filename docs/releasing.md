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
2. Tag the merge commit `vX.Y.Z` and push the tag. The workflow `.github/workflows/release.yml` then runs the checks above and, in its job `build`, `release.py release --tag vX.Y.Z` (it refuses a tree that is not clean) and `release.py image`, which push `ghcr.io/zystem/nim-hsm:X.Y.Z`. The files are:
   `nimhsm_X.Y.Z_linux_amd64.tar.gz`, `nimhsm_X.Y.Z_amd64.deb`, `nimhsm-X.Y.Z-1.x86_64.rpm` and `nimhsm_X.Y.Z.cdx.json` (the bill of materials), kept as the artifact `dist`.
3. The job `release` is the shared workflow `release-program.yml` of [zystem/ci](https://github.com/zystem/ci) (pinned by commit, v0.1.2). It makes a signed provenance of every file (GitHub artifact attestations, the bundle published as `<file>.intoto.jsonl`), an SPDX bill of materials of the source with its attestation, `SHA256SUMS` signed with cosign (keyless, `SHA256SUMS.sigstore.json`), signs the image digest and attests it. It ends with `gh attestation verify` of every file and the image and `cosign verify-blob` of `SHA256SUMS`; a failure stops the release before it is published. Last it creates the GitHub release with the files and the section of `CHANGELOG.md` as its text.

The signer of every signature and provenance of these releases is `zystem/ci/.github/workflows/release-program.yml`, not this repository's workflow (the releases 0.1.0 and 0.1.1 were signed by this repository's own `release.yml`). The level is SLSA Build L2: the files are built by the job `build` of this repository, and the shared workflow attests and signs them; it is not L3.

**A rehearsal that publishes nothing:** run the workflow by hand (Actions, Release, "Run workflow"). It runs the job `build` with the version `0.0.0`: the files and the image are built, nothing is pushed, signed or released, and `dist/` is kept as an artifact of the run. The job `release` runs only for a tag, so the shared workflow is proved only by a real release.

To try the same by hand (the tree must be clean, so commit first):

```bash
python3 tools/release/release.py release --tag v0.1.0
python3 tools/release/pkgtest.py dist 0.1.0
```

`pkgtest.py` installs the deb and the rpm in clean containers and writes `build/pkgtest.xml`.

## Check who signed a tag

The tags are signed with an SSH key of a maintainer. The public keys that may sign are in [allowed_signers](allowed_signers) (the owner and the second maintainer, Juliesergienko). Check a tag with the file:

```bash
git -c gpg.ssh.allowedSignersFile=docs/allowed_signers tag -v v0.1.1
```

It prints `Good "git" signature for … with ED25519 key SHA256:lW4afK66…` for a tag that the owner signed. Run on 2026-12-28 for `v0.1.0` and `v0.1.1`: both good, exit 0 (output cut after the first line). Not run: a tag signed with the second maintainer's key; none exists yet, so check the first one with this command before relying on it. A key is added to the file by a pull request.

## What was run

On 2026-12-14, with the tree of the branch `packaging` before it was committed:

- The container build, twice from nothing (`--no-cache`): the same SHA-256 (`77caeb68a2b1…`).
- The archive, the deb, the rpm, the bill of materials and `SHA256SUMS` from that file, and `pkgtest.py` on them: 24 cases, 0 failed.
- `release.py test`: 68 cases, 0 failed.

On 2026-12-19, the workflow `release.yml` run by hand on `main` (run 50515057881, `publish` off, version `0.0.0`): the checks of `ci.yml`, two builds from nothing with the same SHA-256, the archive, deb, rpm, bill of materials and sums, the keyless signature of `SHA256SUMS`, the provenance of the files, and `release.py verify`: all passed. The files of that run were downloaded: `sha256sum --check` ok; `gh attestation verify` of the archive with and without the bundle exit 0; `pkgtest.py` on its deb and rpm: 24 cases, 0 failed (Debian 12 and 13, Ubuntu 24.04, Fedora); the program in the deb and in the archive has the same SHA-256 (`018cbda2…`). A scan of the bill of materials with Trivy reported nothing, because it could not read the components (they are named by commit, not by a package): it is **not** a vulnerability scan.

On 2026-12-20, the real release `v0.1.0` (run 50622400362). The first run failed at the image push (`denied`): the package `ghcr.io/zystem/nim-hsm` did not give the repository write access; after the owner added the repository under "Manage Actions access" the job was run again and passed. The release was then checked as a consumer: `sha256sum --check`, `cosign verify-blob` and `gh attestation verify` for the four files, `cosign verify` and `gh attestation verify` for the image digest, `docker run ... version` (`nimhsm 0.1.0`): all exit 0. The tag is signed with the maintainer's SSH key and GitHub reports it as verified.

On 2026-12-20, release `v0.1.1` (run 50681985172, the first run passed): the same checks as for 0.1.0, all exit 0 (sums, `cosign verify-blob`, `gh attestation verify` for four files and for the image digest, signed tag verified by GitHub), and the license file in the archive, the image (`docker export`) and the rpm (`rpm -qL` in Fedora).

Not run: the release workflow as it is since 2026-12-21 (the shared `release-program.yml`; the next real release is its first run); the unit under systemd; arm64; a scan of the packages and the image for vulnerabilities with a tool that reads them. The deb and the rpm are not signed themselves (they are checked by `SHA256SUMS` and the provenance).

## Known limits

- Reproducibility holds for the same pinned images and the same Debian package versions of `gcc` and `libc6-dev`: the packages are not pinned (as in hsmgate); a security update of `gcc` in Debian 12 can change the file. The check in CI shows it when it happens; a release records the SHA-256 in `SHA256SUMS`.
- amd64 only. An arm64 build needs a second pinned toolchain and a runner; not done.
- The program is dynamic (the PKCS#11 module is loaded with `dlopen`), so it needs glibc 2.34 or newer.
