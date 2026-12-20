# Install nim-hsm

How-to. For the first run without hardware see "Try it" in the [README](../README.md). The files below are the ones of a release (GitHub releases of this repository, and the image on ghcr.io). Until the first release is out they are made by `tools/release/release.py` (see [releasing.md](releasing.md)); "What was run" says what was checked and what was not.

## What you need

- Linux on amd64 with glibc 2.34 or newer (Debian 12 and 13, Ubuntu 24.04, Fedora; the packages were installed on these, see "What was run").
- For the service as a unit: systemd. For a card: `pcscd` and the OpenSC PKCS#11 module (the packages only recommend them).
- A CA of your own that makes the server and the client certificates, and a configuration file. nim-hsm has no `ca setup` command yet: make the certificates with `openssl` as in the README.

## deb and rpm

```bash
sudo apt-get install ./nimhsm_0.1.0_amd64.deb         # Debian, Ubuntu
sudo dnf install ./nimhsm-0.1.0-1.x86_64.rpm          # Fedora and the like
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
docker pull ghcr.io/zystem/nim-hsm:0.1.0
docker run --rm ghcr.io/zystem/nim-hsm:0.1.0 version
```

Not run: this needs the first release; the output is added to this page after it. You can also build the image yourself:

```bash
docker build --build-arg VERSION=0.1.0 --build-arg COMMIT=$(git rev-parse HEAD) -t nimhsm .
docker run --rm nimhsm version
```

It prints:

```
nimhsm 0.1.0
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
gh attestation verify nimhsm_0.1.0_linux_amd64.tar.gz --repo zystem/nim-hsm --bundle nimhsm_0.1.0.intoto.jsonl
gh attestation verify oci://ghcr.io/zystem/nim-hsm:0.1.0 --repo zystem/nim-hsm
```

The provenance is SLSA Build L2: GitHub signs that this workflow built the file from this commit. It is not L3 (the steps of the job are part of the attested workflow).

Run on the files of a rehearsal of the release workflow (2026-12-19, version `0.0.0`, nothing published): `sha256sum --check` said `OK` for the four files, `gh attestation verify` of the archive against the bundle exited 0, and the workflow's own `release.py verify` ended with `verified: SHA256SUMS and 4 files`. Not run: the same on a real release, `cosign verify-blob` by hand, and the verification of the image (it was not pushed in the rehearsal).
