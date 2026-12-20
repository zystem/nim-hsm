# nim-hsm

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18316/badge)](https://www.bestpractices.dev/projects/18316)

A policy-checked network door in front of a key token: [hsmgate](https://github.com/zystem/hsmgate) written again in Nim.

Private keys stay on a smart card, an HSM, or (for tests) in files. Only clients whose certificate comes from your CA may use them, each for the keys, operations and contexts the policy gives it. Every decision is written to an audit log before the answer goes out. The goal is the same wire behaviour as hsmgate (Transit API, KMS-JSON, REST); `STATUS.md` says what was compared and what was not.

**Status: version 0.1.0 is the first release** (see [CHANGELOG.md](CHANGELOG.md)). Not in it: the gRPC face, `ecies5` in the service, arm64 packages. Read `SPEC.md` ("What will differ") before you replace hsmgate with it.

## When to use it, and when not

- Use it when applications must seal and open secrets with a key that never leaves a card or an HSM, and you want one place that decides who may do what.
- Do not use it as a general secret store: it holds no secrets itself, only keys on tokens and a policy.
- Do not use it where you need a vendor-supported product, or the gRPC face (not built).

## The parts

```
client (certificate) --TLS 1.3--> nimhsm --policy--> audit log (written first)
                                     |
                                     +--> token: `soft` (a key in a file) or `pkcs11` (card or HSM)
```

## Try it (about a minute, no hardware)

Needs `openssl` and the `nimhsm` program on the `PATH` (see "Install" below). The first block makes a throw-away CA, a server and a client certificate, and a key in a file. `openssl` prints a `subject=CN = ...` line for each certificate; nothing else matters here.

```bash
mkdir demo && cd demo
openssl rand -hex 32 > soft-key.hex && chmod 400 soft-key.hex
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -days 30 -subj /CN=demo-ca -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -copy_extensions copy -out server.pem
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -subj /CN=demo -out client.csr
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile client.ext -out client.pem
chmod 400 server.key client.key
```

The configuration. The paths are full, so the shell puts `$PWD` in:

```bash
cat > nimhsm.yaml <<CONFIG
listen: 127.0.0.1:8443
tls: {cert: $PWD/server.pem, key: $PWD/server.key, client_ca: $PWD/ca.pem}
audit: {file: $PWD/audit.log}
tokens:
  - {name: soft, type: soft, keys: {m1: $PWD/soft-key.hex}}
keys:
  demo: {versions: [{token: soft, label: m1}], aad: {mode: fixed}}
clients:
  - name: demo
    identity: {cn: demo}
    keys: {demo: {ops: [encrypt, decrypt], per_minute: 120}}
CONFIG
nimhsm check -config nimhsm.yaml
```

It prints (the fingerprint is different each time):

```
key demo v1 primary token=soft state=ready fingerprint=73ef31b0f6ad34845f9076191427349f312dd890731a60e690782085a621e481
configuration ok
```

Start the service in one terminal:

```bash
nimhsm serve -config nimhsm.yaml
```

```
nimhsm: listening on 127.0.0.1:8443
```

In another terminal, in the same folder, seal and open a value:

```bash
printf hello | nimhsm encrypt -addr https://127.0.0.1:8443 -ca ca.pem -cert client.pem -keyfile client.key -transit-key demo > sealed.txt
nimhsm decrypt -addr https://127.0.0.1:8443 -ca ca.pem -cert client.pem -keyfile client.key -transit-key demo -in sealed.txt
```

`encrypt` prints `sealed under version 1 of key "demo" with context ""` on standard error and writes `vault:v1:...` to `sealed.txt`; `decrypt` prints `hello` (without a newline). The audit log has one line for each call, for example:

```
{"time":"2026-12-14T21:45:51.513314746Z","request_id":"4c9b72e6cc4e271e","client":"demo","face":"transit","key":"demo","op":"encrypt","tls_group":"X25519","result":"ok"}
```

That output was made on 2026-12-14 with the program built in the container (see [docs/releasing.md](docs/releasing.md)). No test runs these README commands yet.

Next: [docs/install.md](docs/install.md) to put it on a host or in a container. `deploy/nimhsm.minimal.yaml` is the same configuration with system paths.

## Install

| Way | For | What you get |
|---|---|---|
| deb / rpm package | a host, production | `/usr/bin/nimhsm`, a systemd unit, a service account; no configuration |
| container image `ghcr.io/zystem/nim-hsm` | Kubernetes, Docker | the program and the OpenSC PKCS#11 module on a distroless base |
| archive `nimhsm_<version>_linux_amd64.tar.gz` | a hand installation, tests | the program, the unit, the example configuration |
| `tools/release/release.py` and the `Dockerfile` | building it yourself | the same bytes as the release |

[docs/install.md](docs/install.md) has the commands, how to check what you downloaded, and what was run.

## Words

- **Token**: where a private key lives: a file (`soft`) or a card or an HSM through a PKCS#11 module (`pkcs11`).
- **Face**: one API the service speaks: Transit, KMS-JSON, REST.
- **Context**: a string bound to a sealed value; it must be the same to open it.
- **Policy**: which client may do which operation with which key, and how often.

## Documents

| Want to | Read |
|---|---|
| know what it is and how it differs from hsmgate | `SPEC.md`, `STATUS.md` |
| install it | [docs/install.md](docs/install.md) |
| build it from source | [docs/building.md](docs/building.md) |
| make and check a release | [docs/releasing.md](docs/releasing.md) |
| upgrade, or move from hsmgate | [docs/upgrading.md](docs/upgrading.md) |
| understand the design and the security model | [docs/architecture.md](docs/architecture.md), [docs/security-requirements.md](docs/security-requirements.md), [docs/security-policies.md](docs/security-policies.md), [docs/threat-model.md](docs/threat-model.md), [docs/assurance-case.md](docs/assurance-case.md) |
| contribute, and know who decides | [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [docs/roadmap.md](docs/roadmap.md) |
| report a security problem | [SECURITY.md](SECURITY.md) |
| see what changed | `CHANGELOG.md` |

License: MIT.
