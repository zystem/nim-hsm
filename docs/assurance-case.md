# Assurance case

Explanation. Why the requirements of [security-requirements.md](security-requirements.md) are met, with the evidence in the repository. It is an argument by the maintainer, not an audit; each claim says where to look, and a claim that was not run says "not run". The model is [threat-model.md](threat-model.md); the parts are in [architecture.md](architecture.md).

## 1. Trust boundaries

1. **Network to listener**: untrusted peers meet TLS 1.3 first; the identity of a client comes from its certificate and/or a signed credential, never from a header.
2. **Listener to policy**: every request is judged by one policy (client, key, operation, context, rate) before the token is asked.
3. **Service to token**: the only path to a card's private key; behind a finite gate.
4. **Service to audit log**: the line is written before the answer; a failed write fails the call.
5. **Operator to service**: files, signals and a local socket on the host, not on the network.
6. **Build to user**: pinned inputs, a build repeated to one file, signed release files (not made yet).

## 2. Secure design principles (Saltzer and Schroeder)

| Principle | How it is applied |
|---|---|
| Economy of mechanism | the crypto is BearSSL through one module (`crypto.nim`); no primitive of our own except HChaCha20 (in `crypto.nim`, checked by the Wycheproof vectors); the faces share one core |
| Fail-safe defaults | deny by default; an unknown or duplicate field of the configuration is an error; a reload that fails changes nothing |
| Complete mediation | policy is checked on every request, not at login |
| Open design | the formats are hsmgate's, written in `SPEC.md` and `docs/`; security does not rest on secrecy of the design |
| Least privilege | grants per client, key and operation; a `soft` or `pkcs11` token is the only holder of a key; the packaged unit runs as its own user (`packaging/nimhsm.service`) |
| Fail closed and audit | the audit line is written before the answer |
| Psychological acceptability | one YAML file and `nimhsm check` before serving |

## 3. Common weaknesses countered

| Weakness (CWE, OWASP Top 10) | Counter | Evidence |
|---|---|---|
| Malformed input, injection (CWE-20, CWE-74) | strict parsers with size limits; no shell, SQL or templates in the program | fuzz targets `fhttp1`, `fb64`, `fecies`, `fconfig`, `fjwt`, `fsigv4` ([fuzzing.md](fuzzing.md)); `tests/thttp1.nim`, `tests/tconfig.nim` |
| Broken access control (A01) | deny by default; per-grant policy | `tests/ttransit.nim`, `tests/tconfig.nim` |
| Cryptographic failures (A02) | BearSSL only; AEAD binds name, version and context; compare in constant time; Wycheproof vectors; no branch on a secret; no copy of a secret left | `tests/tcrypto.nim`, [wycheproof.md](wycheproof.md), [constant-time.md](constant-time.md), [dudect.md](dudect.md), [wipe.md](wipe.md) |
| Authentication failures (A07) | mutual TLS, signed requests, RS256 or PS256 bearer tokens with expiry; a key above 4096 bits is refused when read | the Wycheproof RSA vectors ([wycheproof.md](wycheproof.md)), `tests/tcrypto.nim`; the parsers of `jwt.nim` and `sigv4.nim` are fuzzed (`fjwt`, `fsigv4`). The TLS client refuses a wrong certificate (`tests/ttlsclient.nim`). Mutual TLS is run by `tools/cross-test.py` and the conformance suite against hsmgate's, not by a unit test |
| Logging failures (A09) | audit before the answer; no secrets in the log | `tests/taudit.nim` |
| Vulnerable components (A06) | pinned sources by commit and hash; Renovate for the workflows, the Dockerfiles and the pins (a custom manager for `pins.json`). **No scanner of the Nim dependencies for known vulnerabilities**: Renovate updates them, it does not scan them | `tools/release/pins.json`, `renovate.json` |
| Integrity of the build (A08) | the pinned compiler image by digest; the program built twice must be one file | CI job `reproducible` |
| Memory safety | Nim's checks (`--panics:on`, range checks); C only in the wrapper modules, fuzzed and run under AddressSanitizer | [fuzzing.md](fuzzing.md) |
| Denial of service (CWE-400) | body limits, a finite gate (`busy`), timeouts | `tests/thttp1.nim`, `tests/ttransit.nim` |

## 4. Hardening

The release build is position independent (`-fPIE`, `-pie`), with `relro` and `now`, stripped, with no build id and no build path (`tools/release/release.py`); the image is distroless; the unit runs as a system user; TLS 1.3 only (plain HTTP only on a loopback address by a flag that says it is insecure); secrets are read from files with a checked owner and mode.

## 5. Gaps (known)

One maintainer and no second reviewer; no audit of the code or of the libraries; no `mlock`; the only static analysis tool for Nim is nim-analyzer, the owner's own, with a limited list of rules (required check of `main` since 2026-12-30); no signed release yet; checks not run on arm64. See [roadmap.md](roadmap.md) and [STATUS.md](../STATUS.md).
