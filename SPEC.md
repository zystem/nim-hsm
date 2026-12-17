# nim-hsm: a second implementation of hsmgate in Nim, a specification

> Copied on 2026-12-14 from `docs/design-nim-hsm.md` of [hsmgate](https://github.com/zystem/hsmgate) (branch `nim-hsm-spec`, not yet merged there). Links to hsmgate files point to `main` of hsmgate; a file that exists only on that branch (for example `design-pq-sealing.md` after its update) shows its new text only after the merge. This copy is the working one of the nim-hsm project.

**Status: a proposal, written 2026-12-14. Nothing of it is written.** The page says what `nim-hsm` is to be, what it must do exactly as hsmgate does, what it may do differently, in which order it is built and how it is shown to be right. It changes nothing in hsmgate. Where this page and [specs/](https://github.com/zystem/hsmgate/blob/main/docs/specs/README.md) disagree about what the service does, **the specs are right** and this page is wrong.

## What it is, and why

`nim-hsm` is **hsmgate written again in Nim**: a policy-checked network door in front of a key token, with the same configuration file, the same four faces (Transit, KMS-JSON, gRPC, REST), the same sealed formats, the same audit line, the same admin socket. A program or a person that works against hsmgate works against `nim-hsm` without a change.

Why a second implementation:

| Reason | What it gives |
|---|---|
| A second implementation of the **format** | A text sealed by one opens in the other, in both directions. A fault in the format, the specification or a library shows as a disagreement. This is the strongest check there is for `ecies5` ([design-pq-sealing.md](https://github.com/zystem/hsmgate/blob/main/docs/design-pq-sealing.md)): its envelope was written by one author |
| Other algorithms, in a place where they cannot hurt the reference | Key exchanges that Go's standard library does not have (FrodoKEM and others) can be tried in `nim-hsm` **without** changing what hsmgate promises |
| One language with the other projects of the maintainer | the TLS library, the gRPC library, the CI and the test tools of those projects are written in Nim |
| A small, static binary without a runtime | to be measured, not assumed (see "Footprint") |

When **not** to use it: while it is not finished (see the order of work), when you need the Go crypto module validated for FIPS 140-3 ([compliance.md](https://github.com/zystem/hsmgate/blob/main/docs/compliance.md); `nim-hsm` has no counterpart, see "What it will not do"), or when you need a library that has had an independent audit.

## The rule: the behaviour is hsmgate's

`nim-hsm` is **conformant** when it passes the same black-box tests as hsmgate. The tests describe the service from outside and must run against either binary:

- the Transit API: [specs/transit.md](https://github.com/zystem/hsmgate/blob/main/docs/specs/transit.md) and [api/openapi.yaml](https://github.com/zystem/hsmgate/blob/main/api/openapi.yaml), with the clients that hsmgate was tried with (OpenBao's `seal "transit"`, `vault-kubernetes-kms`, the Go client of this repository);
- the KMS-JSON, gRPC and REST faces: [specs/kms-json.md](https://github.com/zystem/hsmgate/blob/main/docs/specs/kms-json.md), [kms-grpc.md](https://github.com/zystem/hsmgate/blob/main/docs/specs/kms-grpc.md), [kms-rest.md](https://github.com/zystem/hsmgate/blob/main/docs/specs/kms-rest.md), with the vendor client libraries;
- the sealed formats: [specs/ecies2.md](https://github.com/zystem/hsmgate/blob/main/docs/specs/ecies2.md) with its test vectors `testdata/vectors/ecies2.json`, and the later ones ([design-pq-sealing.md](https://github.com/zystem/hsmgate/blob/main/docs/design-pq-sealing.md));
- the audit line and every result word ([audit-log.md](https://github.com/zystem/hsmgate/blob/main/docs/audit-log.md)); the admin socket ([api/admin.yaml](https://github.com/zystem/hsmgate/blob/main/api/admin.yaml)); the metrics;
- the configuration: every setting, default and refusal of [configuration.md](https://github.com/zystem/hsmgate/blob/main/docs/configuration.md). **An unknown field is an error**, a duplicate name is an error, a limit that would read as "none" by accident is an error: the same files must be accepted and the same files refused.

**What this needs from hsmgate** (and does not have yet): the tests that now live inside the Go packages and talk to the code directly must be turned, where they can be, into tests that talk to a running service through its address and the admin socket, so that one test suite runs against both programs. That work belongs to hsmgate and is a **first step** of this project (phase 0 below). Until it is done, "conformant" is not a thing that can be shown, and the page must not claim it.

Differences allowed: the internal structure; the language of the messages of the program that are not part of the contract (the audit result words and the HTTP answers **are** part of it); the performance. Differences **forbidden** unless written in "What will differ" below: anything a client or an operator can see.

## What it will not do (and says so)

| Not done | Why | What the program does |
|---|---|---|
| FIPS 140-3 mode (`require_fips`) | The validated module is Go's. No validated module is planned for Nim and BearSSL | `require_fips: true` is **refused at start** with a message that says so. It never starts "as if"; the compliance page of `nim-hsm` says it has no FIPS claim |
| The `-fips` image and `GODEBUG=fips140` | the same | none |
| `hsmgate dev`, `ca`, `setup` (the terminal tool) | they make files and are not the service. They stay in the Go program in the first versions: `nim-hsm` reads what they write | `nim-hsm` has `serve`, `check`, `unlock`, `encrypt`, `decrypt`, `ping`, `version`. A later phase may bring `ca` and `dev` |
| A platform other than Linux | the libraries below run on Linux x86-64 and arm64 only | stated in the supported-versions page |

## The parts and what exists

The maintainer's own libraries are the starting point. What each **is** was read in its README on 2026-12-14; that it **does what hsmgate needs** is not checked and is the work of phase 1.

| Need | Candidate | State |
|---|---|---|
| TLS 1.3 server with required client certificates, ALPN | [nim-bearssl-tls](https://github.com/zystem/nim-bearssl-tls) on [BearSSL with TLS 1.3](https://github.com/zystem/BearSSL) | exists; its own README: not audited, version 0.x, Linux only. Not checked: certificate chains of the size hsmgate's CA makes, reload of the certificate without dropping connections, the key-exchange name for `tls_group` |
| Post-quantum key exchange in TLS (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and `require_post_quantum` | the same, with mlkem-native | the README says the post-quantum part is optional and uses copied code (mlkem-native). Which of the three groups exist: **not checked** |
| HTTP/2 and gRPC | [nimgrpc](https://github.com/zystem/nimgrpc) (nghttp2 and BearSSL) | exists; unary calls and TLS are in its README |
| HTTP/1.1 for Transit, KMS-JSON, REST | to be chosen: a small parser of our own over the TLS object (a few hundred lines, fuzzed) or [GuildenStern](https://github.com/olliniinivaara/GuildenStern) (plain sockets: it would have to sit behind the TLS layer) | **open** |
| JSON | [nim-yyjson](https://github.com/zystem/nim-yyjson) | exists, not checked here |
| Metrics | [nim-promlite](https://github.com/zystem/nim-promlite) | exists, not checked here |
| YAML for the configuration | none chosen | **open**: a library (NimYAML) with the strict rules above, or a parser of the subset that the configuration uses. The refusal of unknown and duplicate fields must be tested whichever is taken |
| PKCS#11 | none | to be written: a binding that opens the module with `dlopen` and calls `C_Initialize`, `C_OpenSession`, `C_Login`, `C_DeriveKey` (`CKM_ECDH1_DERIVE`), `C_Sign` (`CKM_ECDSA`). The behaviour hsmgate has after a card goes away ([tokens/smartcard-hsm.md](https://github.com/zystem/hsmgate/blob/main/docs/tokens/smartcard-hsm.md)) must be copied: drop the session on `CKR_GENERAL_ERROR`, one PIN try, `token_serial` rules |
| ECDH P-256, ECDSA, AES-256-GCM, HKDF, HMAC, SHA-2, constant-time compare | BearSSL | the primitives exist in BearSSL; whether HKDF and AES-GCM are exposed as hsmgate needs them: **not checked** |
| ML-KEM-768 for sealing | mlkem-native (inside the TLS fork) | exists as C code; a Nim wrapper of its KEM interface: to be written |
| HPKE with the hybrid KEM `MLKEM768-P256` | none | to be written from RFC 9180 and the draft; **checked against the output of Go's `crypto/hpke`** (cross vectors, below) |
| RSA verification for the JWT and OAuth assertions | BearSSL | exists as a primitive; the rules (key size 2048 or more, `aud` lists) are ours |
| AWS-style request signing (SigV4) | none | to be written |
| Audit log with `fsync`, rotation, a refusal to answer when it cannot be written | none | to be written; the rules are in [audit-log.md](https://github.com/zystem/hsmgate/blob/main/docs/audit-log.md) |
| CI and test results as XML | [CiNim](https://github.com/zystem/CiNim) | exists |

The size of what is to be written: hsmgate is about 10,200 lines of Go in `internal/` and 1,700 in `cmd/`, without tests (counted 2026-12-14). Nim is not shorter by itself; the estimate is not made here.

## How it is built

**Threads and blocking sockets**, as nim-bearssl-tls is made for: a connection is handled by one thread; the token is behind a **gate** that lets in a finite number of calls and answers `busy` (503) when the line is too long, exactly as hsmgate's gate ([configuration.md](https://github.com/zystem/hsmgate/blob/main/docs/configuration.md), `limits`). A card serves one operation at a time, so the gate holds one place for it.

**Secrets in memory**: the PIN and the keys of soft tokens are held in memory that is wiped when it is no longer needed and is never written to the swap (`mlock`); a value that is a secret has a type of its own that has no `$` and no way into a log. Nim's own garbage collector (ARC/ORC) does not wipe; the wiping is explicit and tested.

**Memory safety**: Nim is safe except where it calls C and where unchecked casts are used. The rule is: **no `cast`, `ptr` arithmetic or `{.emit.}` outside the small modules that wrap C** (BearSSL, mlkem-native, PKCS#11, nghttp2), and each of those has its own tests and fuzz targets. The build uses `--panics:on`, range checks and overflow checks in every release build (no `-d:danger`).

**Constant time**: comparisons of secrets and tags use the BearSSL routine; no branch on a secret in our code. Not proven; reviewed.

**Dependencies**: the C sources are inside the repositories (BearSSL, mlkem-native) and pinned by hash; Nim packages by the lock file of CiNim. Each is listed in a bill of materials in the release, as hsmgate's are.

## What will differ (written here when it is decided)

A difference goes in this table **before** it is built: what, why, which test shows it. Rows added 2026-12-14 from what the first code found ([STATUS.md](STATUS.md)).

| Difference | Why | Test |
|---|---|---|
| `tls.require_post_quantum` agrees only to `X25519MLKEM768`, not to `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` | the BearSSL engine of nim-bearssl-tls has only that hybrid group (its roadmap lists the others); the audit line has `tls_group` from library 0.2.0 (commit bf57e0a, not released) | `tools/conformance.py` (the suite's tests of the key exchange pass, 2026-12-14); a test of a client that offers only another hybrid group: not run |
| YAML anchors, aliases and a second document are errors | the reader is built on NimYAML's event parser; hsmgate's loader takes them | `tests/tconfig.nim` (to add) |
| TLS session resumption is off | a resumed session is not checked against the CA again; hsmgate re-verifies the chain at every request | a reload test (to add) |
| After a reload, a connection already open keeps the TLS configuration (and CA) it was made with | the library fixes a configuration per connection; hsmgate re-verifies each request against the current CA | to add: the test of `transit.md` section 1 |
| No ALPN is negotiated on the Transit listener, and the gRPC face cannot share it | hsmgate's own client sends no ALPN; the TLS library refuses a client without ALPN once it has an ALPN list, on purpose (a defence against ALPACA), and its owner dropped the request for another mode (2026-12-14). So one listener cannot serve HTTP/1.1 clients that send no ALPN and gRPC clients. A gRPC face, if built, needs a listener of its own (`h2` only): a difference from hsmgate that is not yet decided | `tools/cross-test.py` (Transit); gRPC not built |
| `require_fips: true` is refused at load (also by `check`) | no FIPS 140-3 module ([What it will not do](#what-it-will-not-do-and-says-so)) | `tests/tconfig.nim` |
| An RSA public key of more than 4096 bits for the bearer tokens is refused when it is read | BearSSL's verification takes a modulus of at most 4096 bits (`BR_MAX_RSA_SIZE`); a longer key was refused at every request without a reason. hsmgate's Go code may take it (not checked) | `tests/tcrypto.nim`, and the Wycheproof run (the 8192-bit vectors are refused) |

## Post-quantum

1. **`ecies5` is byte-for-byte the one of hsmgate** ([design-pq-sealing.md](https://github.com/zystem/hsmgate/blob/main/docs/design-pq-sealing.md), variant A): HPKE with the hybrid KEM `MLKEM768-P256`. A text sealed by hsmgate opens in `nim-hsm` and the other way round. The test is the cross vectors: hsmgate (Go, `crypto/hpke`) writes a file of sealed texts with their keys, `nim-hsm` opens it, and the reverse. The files are kept in both repositories.
2. **If the two disagree, nothing is "fixed" in one of them until the specification is read.** The draft ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)) decides; a disagreement is a finding for both.
3. **Further key exchanges** (the reason the project exists) are **experimental suites** with tags that begin with `x`, never written unless the key says `experimental: true`, and **not** in the compatible set. Each needs, before it is written at all:
   - a published specification of how it is combined with the P-256 ECDH of the card (the rule of hsmgate: no construction of our own);
   - a test vector from a source that is not us;
   - a page that says what is not known.

   Candidates, none looked at in depth: **FrodoKEM** (conservative lattice KEM; ISO and some European agencies name it; not a NIST standard); **HQC** (code-based; selected by NIST as an additional algorithm in 2025, whether a standard exists now is **not checked**); **Classic McEliece** (huge public keys; the German agency was reported on 2026-12-14, by a secondary source only, to advise against new use after an attack estimate: **not confirmed**). A hybrid with P-256 is kept in each case: opening needs the card **and** the new secret.

## Tests, and what is said to have been run

- **The same black-box suite against both programs**, results as JUnit XML read with a parser (a result file that is missing or not closed is a failure even when the exit code is 0).
- **Cross vectors** of every sealed format, both directions (above).
- **The clients** of hsmgate's own verification: OpenBao `seal "transit"`, `vault-kubernetes-kms` with a real kube-apiserver, the Go client, the vendor SDKs of the other faces.
- **A card**: the SmartCard-HSM tests of [tokens/smartcard-hsm.md](https://github.com/zystem/hsmgate/blob/main/docs/tokens/smartcard-hsm.md) repeated (unplugged reader, restart of `pcscd`, wrong PIN, `token_serial`).
- **Fuzz** targets for every parser that reads bytes from outside: HTTP, JSON, protobuf, the sealed text, the configuration, the JWT, the SigV4 header.
- **Sanitizers**: AddressSanitizer and LeakSanitizer on the whole suite, never with leak detection off; the `vm.mmap_rnd_bits` check of CiNim first.
- **Ports** chosen by tests are below 32768 and checked free.
- **Nothing switched off**: a test that cannot run somewhere says what did not run and where it runs.
- A page of the project says **what was run, on what, and when**, and writes "not run" for the rest, as hsmgate does.

## Footprint (to be measured)

Size of the static binary, the memory at idle and at the limit of connections, the latency of a `decrypt` with a software key and with the card, compared with hsmgate on the same machine. **Nothing is measured yet**; no claim of "smaller" or "faster" is made until it is.

## The order of work

| Phase | What | It is done when |
|---|---|---|
| 0 | In hsmgate: the black-box suite that runs against an address; the cross-vector files; the list of the contract (this page's "rule") | the suite runs against hsmgate in CI and its result is XML |
| 1 | A skeleton: repository, CI, the configuration reader (strict), a soft token, `ecies2`, the Transit face, the audit line, `check`, `version` | the black-box suite passes for Transit with a soft token; `ecies2` vectors open both ways |
| 2 | The card: PKCS#11, the gate, `unlock`, the admin socket, `ping` | the card tests of the SmartCard-HSM pass |
| 3 | The other faces: KMS-JSON, gRPC, REST, with their credentials; metrics; rotation of the audit; reload by SIGHUP | the suite passes for every face |
| 4 | `ecies5` (the Go side of it exists first, in hsmgate) and the `tls.require_post_quantum` rules | the cross vectors open both ways; the hybrid TLS groups are agreed |
| 5 | Packaging and release: static binary, deb, rpm, image, signatures, provenance, bill of materials, documentation by the rules of [writing-docs.md](https://github.com/zystem/hsmgate/blob/main/docs/writing-docs.md), the OpenSSF badge | a release that someone who is not the author can verify with a page of its own |
| 6 | Experimental suites | each by the rules above |

A phase is not started before the one before it is done, except that phase 4 on the Go side may go on in hsmgate while phases 1 to 3 are written.

## To decide

1. **Where it lives**: its own repository (a name that says Nim and is not a product name), its licence, who owns it. `nim-hsm` is a working name.
2. **HTTP/1.1**: a small parser of our own, or an existing server behind the TLS layer.
3. **YAML**: a library or a parser of the subset.
4. **The tools** (`ca`, `dev`, `setup`): stay in Go, or are written again later.
5. **Who reviews** the envelope of `ecies5` and each experimental suite: a person who did not write them.
6. **Whether to promise compatibility for good**: that the black-box suite is the contract for both programs for as long as both exist, and a change of the contract is made in hsmgate first.
