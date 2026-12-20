# What nim-hsm does now, and what was run

Written 2026-12-14. [SPEC.md](SPEC.md) says what the project is to be; this page says how far it
is. A claim that was not run is written "not run".

## Done (phase 1, in part)

| Part | What | Where |
|---|---|---|
| `ecies2`, `ecies3`, `ecies4` | seal and open; all valid and invalid vectors of hsmgate's `testdata/vectors/ecies2.json` | `src/nimhsm/ecies.nim`, `crypto.nim` |
| Configuration | strict YAML reader (unknown field, duplicate key, wrong type are errors) and all the checks of `internal/config` for Transit, KMS-JSON, gRPC and REST settings | `yamltree.nim`, `config.nim` |
| Policy, rate limits, gate | deny by default, per client and key, per-minute and per-day windows, finite line to the token | `policy.nim`, `gate.nim` |
| Soft token | key files of 64 hex digits, checked as hsmgate checks them (regular file, owner, no group/other permission) | `backend.nim`, `util.nim` |
| `ecies5` (core) | HPKE base mode with the hybrid KEM MLKEM768-P256, HKDF-SHA256, AES-256-GCM, as in hsmgate's design page; SHA3-256 and ML-KEM-768 (the BearSSL fork's mlkem-native); the P-256 part by the token's ECDH; NOT wired into the configuration, Transit or the KMS faces (see below) | `ecies5.nim`, `sha3.nim`, `crypto.nim` |
| Audit | one JSON line per decision, written before the answer; file mode 0640; rotation by size (`max_size_mb`, `max_files`); `fsync` with the directory; the end of a cut line repaired; SIGHUP reopen; the write time limit (`write_timeout_seconds`: a reader that stopped reading refuses the calls, does not hang them) | `audit.nim` |
| Transit face | `encrypt`, `decrypt`, `rewrap`, `keys/<name>`, `sys/health`, `lookup-self`, `renew-self`, with the answers and result words of `specs/transit.md` | `transit.nim` |
| Listener | TLS 1.3 only, client certificate required, one thread per connection, HTTP/1.1 keep-alive, own request parser | `server.nim`, `http1.nim` |
| KMS-JSON face | all five usages: `key_agreement`, `encrypt_decrypt`, `sign_verify`, `generate_verify_mac` (and `GenerateRandom`); SigV4 verifier; blobs `HGK2` | `kmsjson.nim`, `sigv4.nim`, `creds.nim` |
| REST face | the token endpoint (client secret, or an RS256 / PS256 assertion with `aud`, `sub`, life and time checks, access tokens bound to the credential), discovery, keys (JWK of a signing key), sign, verify, encrypt, decrypt, wrapkey, unwrapkey, rng; the shared operations (`ops.nim`) | `kmsrest.nim`, `jwt.nim`, `ops.nim` |
| Admin socket | `GET /status`, `POST /unlock`, `GET /metrics` (404: metrics not written) | `admin.nim` |
| PKCS#11 token | `pkcs11` tokens through dlopen: one login and one try of the PIN, `pin_file` (tried once, now or when the card is first seen), `token_serial` rules, a session opened again when the card goes away, the module started again on `CKR_GENERAL_ERROR`, `unlock` on the admin socket, views kept over a reload | `p11api.nim`, `pkcs11tok.nim`, `app.nim` |
| Metrics | `GET /metrics` on the admin socket, basic and full detail, the token state, the gate, evicted tokens, process gauges (no Go runtime gauges) | `metrics.nim`, `app.nim` |
| Commands | `serve`, `check` (prints what `hsmgate check` prints), `unlock`, `encrypt`, `decrypt` (one value, `-in-dir`, `-in-files`, `-k8s`), `ping`, `version` | `src/nimhsm.nim`, `cli.nim`, `flags.nim`, `httpsclient.nim` |

## What was run (2026-12-14, Linux x86-64, Nim 2.4.0, gcc 13)

- `tools/run-tests.py`: 59 test cases in 8 programs, all pass; results are JUnit XML in
  `build/results/` and the script reads them with an XML parser.
- `hsmgate.minimal.yaml` and `hsmgate.example.yaml` of hsmgate 0.12.4 (main) are accepted by
  `nimhsm check`'s reader. `nimhsm check` on a file made by `hsmgate dev` prints the same lines as
  `hsmgate check` (compared with `diff`).
- `tools/cross-test.py`: hsmgate's own client (`hsmgate encrypt`, `hsmgate decrypt`) against both
  servers with the same soft key, certificates and policy. A text sealed by nim-hsm opens in hsmgate and
  the other way round, for a `fixed` key and a `context` key; a wrong context is refused with the same
  message by both. 8 steps, all pass. Needs a built hsmgate and a `hsmgate dev` directory.
- `curl` with and without a client certificate: without one the handshake fails; with one the
  answers have the status, headers and JSON of hsmgate.

- **hsmgate's black-box suite** (`conformance/` of hsmgate PR 164, not merged on 2026-12-14; run
  with `tools/conformance.py`): **30 of 31 tests passed**; with the 35 tests of 2026-12-14 (PR 166) and nim-bearssl-tls at commit bf57e0a **all 35 pass**
  (before that library change 32 of 35 passed; the three that failed were the key exchange: `tls_group` and `tls.require_post_quantum`). The first
  run found two faults of this program, now fixed: the admin socket did not exist, and bytes of a
  TLS record that the engine did not take at once were dropped (a larger request hung).
  The admin socket answers `GET /status`, `POST /unlock` (a soft token takes no PIN) and `GET /metrics`
  (404: metrics are not written yet).

- **`tools/diff-kmsjson.py`** (2026-12-14): the same signed requests to hsmgate and to nimhsm with the same
  keys, certificates and policy; 89 checks, 0 differences: status, error type, retry header and JSON of 60 request
  cases are equal (CreationDate aside), and what is random is checked across (sealed, signed or MAC'd by one
  program, opened or verified by the other, both ways; the MAC is byte-equal; a signature verifies with the
  python `cryptography` library; the shared secret equals a local ECDH). Not run: the vendor SDKs (the test
  of hsmgate with the Go SDK and boto3 needs their modules), a card.

- **The card path** (2026-12-14): `tools/e2e-pkcs11.py` runs hsmgate and nimhsm on the same scenario with a PKCS#11
  module in software (`tests/fakep11`, built `nim c --app:lib --mm:arc -d:useMalloc`): locked at start, encrypt
  without a PIN, a refused decrypt, a wrong PIN (one try spent, not repeated), the right PIN, an unlock of an
  unlocked token, the card taken out and put back (the kept PIN is used), a `pin_file` at start, `check` sending no
  PIN, the audit lines of the unlocks; every answer equal (status, text), 21 checks. `tests/tpkcs11.nim`: 12 cases of
  the token logic with an in-process fake. `tests/tp11api.nim`: the function list of the binding equals the symbols
  of the real `opensc-pkcs11.so` (all but `C_GetInfo`, which OpenSC lists as an alias) and the module starts and finds
  no slot (no reader here).
- **A real card** (2026-12-14, a SmartCard-HSM behind `opensc-pkcs11.so` and `pcscd` on a Debian 13 host with a running
  hsmgate 0.12.3 that uses the same card; nimhsm run beside it for a few seconds, then stopped, its files removed):
  (1) `nimhsm check` and `hsmgate check` on the same token gave the same fingerprint of the public key
  (`da9a67e3...435e`): slots, token info, session, `C_FindObjects` and `C_GetAttributeValue(CKA_EC_POINT)` are right on a
  real module, with no PIN sent. (2) `tools/real-card.py` (run on the host as the service user, with a throw-away CA and the
  PIN file of the service read by the program only): `pin_file` tried once, the card `ready`; `encrypt`; `decrypt` opened
  it (the ECDH was done by the card with `C_DeriveKey`); a wrong context was refused after asking the card; audit lines
  `ok`, `ok`, `invalid_ciphertext`. The service of the host stayed active and logged nothing. Not run on the card:
  signing (the key is a derive key), `unlock` over the admin socket with a PIN typed by a person, a wrong PIN, the card
  taken out, `pcscd` restarted, load, two tokens. SoftHSM2: not run.

- **`tools/diff-kmsrest.py`** (2026-12-14): the same requests to hsmgate and nimhsm, once with a client secret and once with
  RS256 and PS256 assertions; 130 checks, 0 differences (status, challenge and cache headers, error codes and JSON of about 60
  cases per credential kind; sealed, signed and MAC'd by one program and opened or verified by the other, both ways; the
  signature verifies with the published JWK by the python `cryptography` library). The first run found two faults of nimhsm,
  fixed: a version is 32 hex digits with leading zeros, and the port belongs in no comparison. Not run: the vendor SDKs.

- **Metrics and the commands** (2026-12-14): `tools/diff-metrics.py`: the lines of `/metrics` of hsmgate and nimhsm after the same
  requests are equal at both levels (the Go runtime gauges `hsmgate_go_*` are not given; `hsmgate_process_*` are, with Go's `%g` number
  format). `tools/diff-cli.py`: the same command lines for `encrypt`, `decrypt`, `ping` and `unlock` give the same exit status and
  words (the program name aside), and what one program seals the other opens at either service, in directory mode too; 45 checks,
  0 differences. The usage text of `-h` is not the same as Go's.
- **All 35 tests of hsmgate's conformance suite pass** with nim-bearssl-tls at its commit bf57e0a (library 0.2.0, not released).

- **The audit file and the write limit** (2026-12-14): `tests/taudit.nim` (9 cases: mode under a umask, rotation and no split line, a cut
  line ended, reopen, the directory sync that fails, a failed write, the time limit with a stuck sink and its recovery) and
  `tools/diff-audit.py`, both programs under the same conditions: rotation at 1 MiB with two older files (hsmgate 12344 calls, nimhsm
  12345 until the second rotation; no third file, no line split, no file more than a line over the limit); mode 0640 under a umask of 077;
  after `SIGHUP` the lines go to a new file; a stdout pipe that nobody reads with `write_timeout_seconds: 2`: 384 calls answered in both,
  then one 503 after 2.00 s, the next at once, the service answers again when the reader goes on and standard error says a line was
  written late. All equal. Not run: a full disk (the unit test fakes a failed write), `audit.sync` under load and its latency, an
  audit file on a network disk, journald or a container runtime that is stuck, the metrics counter of failed audit writes under that fault.

- **`tools/diff-nocert.py`** (2026-12-14): clients without a certificate at hsmgate and nimhsm: KMS-JSON (SigV4) and REST (client secret):
  an encrypt, a decrypt across the two programs, a key without a grant, the credential of another address, a wrong secret, a request with no
  bearer, the Transit face refused, and the block by address after 25 refused signatures (per face): 15 checks, equal. Not run: `jwt.no_cert`
  (no gRPC face), an address list with IPv6, a client of `no_cert` behind a proxy.

- **`ecies5`** (2026-12-14): `tests/tecies5.nim`: nim-hsm opens the 4 valid texts that Go 1.27.5's `crypto/hpke` made (`testdata/vectors/ecies5.json`, made by
  `tools/gohpke`, the standard library only) and classifies the 10 invalid ones as Go does (damaged, wrong key); the ML-KEM public key made from the
  seed and the fingerprint are equal to Go's; a wrong key or a damaged envelope is judged before the token is asked; with the right P-256 part
  and another ML-KEM seed the body does not open. `tools/cross-ecies5.py`: Go opens the texts that nim-hsm sealed, 4 valid and the refusal of another
  additional data. SHA3-256 is checked against Python's `hashlib` (empty, "abc", 1000 bytes).
  **hsmgate has no `ecies5` code yet** (its page says "a proposal"; its names `ecies5`, `pq_secret`, `refuse_older_suites` are still open), so the
  envelope here follows the page and fills what it leaves open as: fingerprint = SHA-256 of the HPKE public key (ML-KEM key of 1184 bytes then the P-256
  point of 65), `info` = "hsmgate/ecies5|" and the fingerprint as 64 hex digits, `enc` and the ciphertext as lowercase hex. Not done until hsmgate agrees:
  the settings, Transit, `rewrap` from `ecies2`, the size limits, `check` printing both fingerprints, the vectors kept in both repositories.

## Not run, not done

- The suite lists what it does not check (KMS faces, card, locked token, `busy`, rotation, post-quantum
  groups, audit rotation, a failing audit log, the `encrypt`/`decrypt` commands); **a pass is not a
  claim of conformance** (its README says so too). `tools/cross-test.py` is eight steps, not that suite.
- Not done: `ecies5` in the service (the core is done, see above), publishing a release (the packaging is done, see below), the gRPC
  face (it needs a listener of its own, see below), `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
- Not run: AddressSanitizer, fuzzing, load, any other client than hsmgate's own and `curl`,
  OpenBao and `vault-kubernetes-kms`, arm64.

## Packaging and release (phase 5, 2026-12-14)

What the tree has: the pins (`tools/release/pins.json`: Nim 2.4.0, `bearssl_tls` v0.3.4, `bearssl`, NimYAML v2.2.0, nfpm, the base images), the `Dockerfile`
(build in a Debian 12 container, image on distroless with the OpenSC module), `tools/release/release.py` (deps, toolchain, build, archive, deb and rpm
by nfpm, CycloneDX bill of materials, checksums, `test`, `repro`, `release`, `image`), `tools/release/pkgtest.py`, `packaging/` (unit, sysusers file, nfpm
config), the workflows `ci.yml` and `release.yml`, `README.md`, `docs/install.md`, `docs/releasing.md`, `CHANGELOG.md`. The version and the commit are
`-d:nimhsmVersion` and `-d:nimhsmCommit`; `nimhsm version` prints both. `config.nims` takes the pinned sources when `NIMHSM_DEPS` is set.
- **Run**: the build in the container twice from nothing, one SHA-256 (`77caeb68a2b1…`); the hsmgate conformance suite (35) against that file; the
  image built and run (`version`, `check` with a soft token, a `pkcs11` token: a wrong module refused, the OpenSC module loaded and the token `locked`
  with no card); the archive, deb, rpm, bill of materials, `SHA256SUMS`; the packages installed, run and removed in `debian:12`, `debian:13`,
  `ubuntu:24.04` and `fedora:latest` (24 cases, 0 failed); `release.py test` with the pinned sources (68 cases). `bearssl_tls` v0.3.4 replaces the
  checkout of 3b90de9: the conformance suite passes with it.
- **Found while doing it**: the `.gitignore` entry `nimhsm` hid `src/nimhsm/` (now `/nimhsm`); `git archive` leaves out submodules, and `bearssl`
  keeps its C sources in one (`release.py deps` fetches them by the commit the tree names); the Python of Debian 12 has no `tarfile` filters (checked by
  hand in `extract`); nim-lang.org refuses the default user agent of urllib; Ubuntu images do not install `/usr/share/doc`, so the example configuration
  is in `/usr/share/nimhsm`.
- **Not run**: the workflows (nothing pushed); `release.py release` and `image` as a whole (they need a clean, committed tree); cosign; the push of the
  image; the unit under systemd; a card through the container; arm64; a vulnerability scan of the image and the packages; a comparison of the bill of
  materials with a scanner's.

## Findings about the libraries (the SPEC said "not checked")

- **The key exchange of a connection**: nim-bearssl-tls 0.2.0 (commit bf57e0a on its main, not released; `config.nims` takes a checkout
  named by `NIMHSM_BEARSSL_TLS`) gives `keyExchangeGroup`, `enableMlkem768` and `requireHybridGroup`. The audit line has `tls_group` and
  `tls.require_post_quantum` works, with one hybrid group only, X25519MLKEM768.
- **ALPN**: with a list the server refuses a client that sends none, on purpose (the library's owner, 2026-12-14:
  a defence against ALPACA; the request for another mode was dropped), and hsmgate's Go client sends none. Transit
  therefore runs with no ALPN list, and the gRPC face cannot share its port: it would need a listener of its own.
- **Resumption is switched off** (`setSessionLifetime(0)`): a resumed session is not checked against
  the certificate again, and hsmgate checks the chain at every request.
- NimYAML's DOM drops duplicate keys; the strict reader is built on its event parser instead.
- **Clients of `no_cert`** (a credential and an address, no client certificate) work since nim-bearssl-tls 0.3.0 (`allowNoClientCert`, commit
  3b90de9, the merge of PR 14; not released): `sigv4.no_cert` and `oauth.no_cert` are served; the refused credentials are counted by address
  (20 in a minute block that address for the next minute, per face, for requests without a certificate only). `jwt.no_cert` belongs to the
  gRPC face, which is not built.

## Waiting for a decision elsewhere (2026-12-14)

- hsmgate PR 167 (open, not merged, not released) would make the service refuse a TLS client that offers no ALPN
  protocol (and one that offers neither `http/1.1` nor `h2`). nim-hsm serves clients without ALPN today; its TLS library
  already refuses them once a list is set, so the change is one line (`newServerTls(cfg, ["http/1.1"])` in
  `server.nim`). It is **not made yet**: hsmgate's own released client sends no ALPN and `tools/cross-test.py` uses it.
  To do after the merge and the release of the client: set the list, send `http/1.1` from the test tools, and drop
  the ALPN row from the differences table of SPEC.md (the gRPC row stays). Not run: nim-hsm against the PR.

## Fuzzing (2026-12-16)
See [docs/fuzzing.md](docs/fuzzing.md): six targets (HTTP/1.1, base64, the envelope, the configuration, bearer tokens, the request signature), `tools/fuzz/fuzz.py`, a short run on pull requests (the shared workflow of zystem/ci), a weekly long run. Found and mended: a leak on the refusal path of the configuration. Not fuzzed: the JSON bodies of the faces, `ecies5`, PKCS#11 responses. The workflows were not run on GitHub.

### Nim from the mirror image (2026-12-16)

At the request of the CiNim session and the owner, the compiler is taken from `ghcr.io/zystem/nim-upstream:2.4.0@sha256:90010b41…` (`COPY --from=nim /opt/nim`; `release.py toolchain` copies it with `docker create` and `docker cp`; `release.py pins` checks that `pins.json` and the Dockerfiles name the same image, and CI runs it). Run: the build of `ce28c0b` with it gives the same SHA-256 as before (`44d15dd4…`); the ClusterFuzzLite builder image builds and has Nim 2.4.0. Not run: arm64, the GitHub workflows with it.

## Wycheproof vectors (2026-12-16)

Rule from the owner's CLAUDE.md ("Cryptography: Wycheproof vectors and constant-time tests"). Done: `tools/wycheproof/run.py` runs 4060 vectors of the pinned commit `cb2308fa…` against the crypto of the program; 0 failed, 389 skipped with reasons, 231 `acceptable` ones refused and 1 accepted by a recorded decision (docs/wycheproof.md). It found three faults, mended with tests in `tests/tcrypto.nim`: HKDF with a too large output, a non-canonical DER encoding of an ECDSA signature accepted, an assertion on an ML-KEM input of a wrong length. Run on amd64 only; the new CI job `wycheproof` has not run on GitHub; the hsmgate conformance suite was not re-run after the stricter ECDSA check.
Not done: the PKCS#11 mechanisms against a software token with these vectors.

## Constant-time check (2026-12-17)

`tools/ctgrind/run.py`: 17 cases under Valgrind memcheck (TIMECOP style), amd64, gcc, Valgrind 3.22.0; 0 failed, 39 findings dropped by 4 entries of `tools/ctgrind/known.json` with reasons (docs/constant-time.md). The control (`leaky-equal`) is reported; a trial change of `ctEqual` to an early exit was caught. It found one fault, mended: `p256Mul` branched on the result of the multiplication. Not run: the new CI job `ctgrind` on GitHub, arm64, `aesGcmOpen`/`xchachaOpen` (their verdict is public output, so memcheck cannot tell it from a leak), the program as a whole. Not done: dudect (hours, on GitHub Actions or Buildbot), the wipe test.

## Wipe check (2026-12-17)

`tools/wipe/run.py`: 13 cases; each runs an operation, wipes what the test itself holds, stops, and the memory of the process (`/proc/PID/mem`, every readable mapping) is searched for the secrets. 0 failed on amd64 (gcc, release flags); the control that leaks is found, the control that wipes is not (docs/wipe.md). It found, before the fix: the text of a key file and the copy that `strip` made, a second copy of a loaded key, the shared secret of ECDH in the dead stack; all mended. Not run: the new CI job `wipe` on GitHub, arm64, the whole service (HTTP buffers and JSON bodies hold request text that can carry a plaintext; not looked at), the PIN path, PKCS#11. Residue in the stack of BearSSL's own functions was not found for the cases above, but that is what the scan saw, not a proof.

## dudect (2026-12-17)

`tools/dudect/run.py`, our own implementation of the method in `tests/dudect/tdudect.nim`. A local run of 45 seconds per case on amd64 (13th Gen Intel Core i9-13900HX, gcc, release flags; 0.151 hours measured by the programs): 10 cases, none of them above |t| 2.2, except `mlkem-keygen` (|t| 380, the known difference: the public matrix is sampled from rho, in tools/dudect/known.json). Controls: `leaky-equal` |t| 22695, `null` |t| 0.58. The first design of `mlkem-decaps` (two different keys) showed |t| 13.6 because rho differs between keys; it now compares the right `dk` against another one under the same public part (|t| 1.0). **The long run (hours, GitHub Actions, `.github/workflows/dudect.yml`) has not run yet**: a run of 45 seconds proves nothing about a small leak. Not run: arm64, `aesGcmOpen`/`xchachaOpen`, the Nim code of the service. With this the list of the cryptography rule of the owner's CLAUDE.md is done except the vectors listed above.

## More Wycheproof vectors (2026-12-17)

`tools/wycheproof/run.py` now has 38 cases and 8242 vectors (was 18 and 4060): RSA of 3072 and 4096 bits (RS256, PS256), RSA of 8192 bits and the signatures made with SHA-384 and SHA-512 (all must be refused), ECDSA P-256 made with SHA-512 (refused), and HPKE with ML-KEM-768 (decrypt, encap; the sequences and the ChaCha20-Poly1305 ones skipped with reasons). 0 failed on amd64; 3776 skipped, each with its reason in docs/wycheproof.md. It found a limit: a key above 4096 bits is refused by BearSSL at every request, now refused when read, with the reason (written in SPEC.md "What will differ"). The key schedule of `ecies5` takes the suite as parameters so that the HPKE vectors run through it; `tests/tecies5.nim` unchanged and passing. **The hybrid KEM of `ecies5` (id 0x0050) has no Wycheproof vectors; its combiner is checked only against Go's `crypto/hpke` (`tests/tecies5.nim` opens Go's texts, `tools/cross-ecies5.py` has Go open ours; both re-run 2026-12-17 after the change: 9 cases pass, 5 lines of Go's check, 0 not as wanted).** Not run: the CI job on GitHub with the new files, arm64, the hsmgate conformance suite.
