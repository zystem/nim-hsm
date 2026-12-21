# Install nim-hsm

How-to. For the first run without hardware see "Try it" in the [README](../README.md). The files below are the ones of a release (GitHub releases of this repository, and the image on ghcr.io). Until the first release is out they are made by `tools/release/release.py` (see [releasing.md](releasing.md)); "What was run" says what was checked and what was not.

## What you need

- Linux on amd64 with glibc 2.34 or newer (Debian 12 and 13, Ubuntu 24.04, Fedora; the packages were installed on these, see "What was run").
- For the service as a unit: systemd. For a card: `pcscd` and the OpenSC PKCS#11 module (the packages only recommend them).
- A CA of your own that makes the server and the client certificates, and a configuration file. nim-hsm has no `ca setup` command yet: make the certificates with `openssl` as in the README.

## deb and rpm

```bash
sudo apt-get install ./nimhsm_0.1.1_amd64.deb         # Debian, Ubuntu
sudo dnf install ./nimhsm-0.1.1-1.x86_64.rpm          # Fedora and the like
```

The package puts these files, and nothing else, on the host:

| File | What it is |
|---|---|
| `/usr/bin/nimhsm` | the program |
| `/usr/lib/systemd/system/nimhsm.service` | the unit; it starts only when `/etc/nimhsm/nimhsm.yaml` exists |
| `/usr/lib/sysusers.d/nimhsm.conf` | the user and the group `nimhsm`; the unit makes them with `systemd-sysusers` before the start (the package has no install script) |
| `/etc/nimhsm/` | an empty directory for your configuration, certificates and the key files |
| `/usr/share/nimhsm/nimhsm.minimal.yaml` | an example configuration |

The service is not started by the package, and it is not enabled. After you have written `/etc/nimhsm/nimhsm.yaml`:

```bash
nimhsm check -config /etc/nimhsm/nimhsm.yaml
sudo systemctl enable --now nimhsm
```

`check` prints one line for each key version and ends with `configuration ok`. Files that hold a private key (the soft key, the server key) must not be readable by group or others (`chmod 400`), and the service account `nimhsm` must be able to read them: `sudo chown nimhsm: /etc/nimhsm/soft-key.hex /etc/nimhsm/server.key`. The service writes its audit log to `/var/log/nimhsm/` (the unit makes the directory, owned by `nimhsm`); put `audit: {file: /var/log/nimhsm/audit.log}` in the configuration.

The admin socket (`unlock`, `/status`, `/metrics`) has no default: to use it put `admin_socket: /run/nimhsm/admin.sock` in the configuration (the unit makes `/run/nimhsm`, owned by `nimhsm`).

Reload the configuration with `sudo systemctl reload nimhsm` (it sends `SIGHUP`; a file that does not load is refused as a whole).

Remove with `sudo apt-get remove nimhsm` or `sudo dnf remove nimhsm`; your files in `/etc/nimhsm` stay.

## Container image

The release image is `ghcr.io/zystem/nim-hsm:<version>` (pull it by the digest that the release page gives, after you have checked it as in "Check what you downloaded"):

```bash
docker pull ghcr.io/zystem/nim-hsm:0.1.1
docker run --rm ghcr.io/zystem/nim-hsm:0.1.1 version
```

It prints (run 2026-12-20 on the release image, digest `sha256:89c2911692b3ef035215836c844d16e3928fb42680bcdb3aa69ce19f8860adf9`):

```
nimhsm 0.1.1
commit bf7d8fbda8fa6c8f35261a8e290107a55f22e38a
```

You can also build the image yourself:

```bash
docker build --build-arg VERSION=0.1.1 --build-arg COMMIT=$(git rev-parse HEAD) -t nimhsm .
docker run --rm nimhsm version
```

It prints:

```
nimhsm 0.1.1
commit <the commit you built>
```

The image runs as user `10001`, listens on 8443, and has the OpenSC module at `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` (a token of `type: pkcs11` names it as its `module`). It reads `/etc/nimhsm/nimhsm.yaml`; mount your files there, readable by user 10001 with the key files at mode 0400:

```bash
docker run --rm -p 8443:8443 -v "$PWD/etc:/etc/nimhsm:ro" nimhsm
```

The health check is a TCP connect to `127.0.0.1:8443` (`nimhsm ping`); it never touches the token, so a locked card is a state of the service, not a failed container. A card needs the host's `pcscd` socket (`-v /run/pcscd:/run/pcscd`); that way was not run.

## Archive

`nimhsm_<version>_linux_amd64.tar.gz` holds `nimhsm`, `LICENSE`, `README.md`, `CHANGELOG.md`, the example configuration and the unit. Unpack it, copy `nimhsm` to `/usr/local/bin`, and the unit to `/etc/systemd/system` (then change `ExecStart` to the path you used and make the user yourself: the archive has no sysusers file).

## Check what you downloaded

A release has `SHA256SUMS`, a signature of it (`SHA256SUMS.sigstore.json`, keyless, made by the release workflow), a signed provenance of every file listed in it (`nimhsm_<version>.intoto.jsonl`, GitHub artifact attestations) and a bill of materials (`nimhsm_<version>.cdx.json`, CycloneDX 1.5; it lists the pinned sources, the C sources of BearSSL, mlkem-native and glibc). The deb and the rpm are not signed themselves (the rpm says `Signature: (none)`): they are checked by the sums and the provenance.

```bash
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/zystem/nim-hsm/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
gh attestation verify nimhsm_0.1.1_linux_amd64.tar.gz --repo zystem/nim-hsm --bundle nimhsm_0.1.1.intoto.jsonl
gh attestation verify oci://ghcr.io/zystem/nim-hsm:0.1.1 --repo zystem/nim-hsm
```

The provenance is SLSA Build L2: GitHub signs that this workflow built the file from this commit. It is not L3 (the steps of the job are part of the attested workflow).

**Releases after 0.1.1** are signed by the shared workflow of zystem/ci, so the signer to name is `zystem/ci/.github/workflows/release-program.yml`, and each file has its own bundle `<file>.intoto.jsonl`:

```bash
gh attestation verify nimhsm_X.Y.Z_linux_amd64.tar.gz --repo zystem/nim-hsm \
  --signer-workflow zystem/ci/.github/workflows/release-program.yml --bundle nimhsm_X.Y.Z_linux_amd64.tar.gz.intoto.jsonl
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/zystem/ci/\.github/workflows/release-program\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository zystem/nim-hsm SHA256SUMS
gh attestation verify oci://ghcr.io/zystem/nim-hsm:X.Y.Z --repo zystem/nim-hsm \
  --signer-workflow zystem/ci/.github/workflows/release-program.yml
```

Not run: these three commands on a release of nim-hsm (there is none yet; the same commands were run on releases of imagepin made by that workflow, see the zystem/ci README).

Run on the real release 0.1.1 (downloaded 2026-12-20): `sha256sum --check` said `OK` for the four files; `cosign verify-blob` of `SHA256SUMS` printed `Verified OK`; `gh attestation verify` exited 0 for each of the four files; and for the image `cosign verify` and `gh attestation verify oci://ghcr.io/zystem/nim-hsm@sha256:89c29116…adf9` exited 0. The same was run on 0.1.0 with the same result. The release job itself ends with `release.py verify`, which passed. Not run: the same on arm64, and a scan of the packages and the image for vulnerabilities with a tool that reads them.

The license of the project is in the archive (`LICENSE`), the deb (`/usr/share/doc/nimhsm/copyright`), the rpm (`/usr/share/licenses/nimhsm/LICENSE`) and the image (`/usr/share/doc/nimhsm/LICENSE`), checked on 0.1.1 on 2026-12-20. Release 0.1.0 had it only in the archive and the deb.
