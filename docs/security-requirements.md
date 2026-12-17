# What a user can and cannot expect, in security

Reference. It is the list of what nim-hsm is built to give, and what it does not. A claim here is one that the code or a test shows; what was run and what was not is in [STATUS.md](../STATUS.md).

## Can expect

- **The private key of a card or HSM does not leave it.** The service asks the token for one ECDH or one signature. A key of a `soft` token is in a file and is held in the service's memory; use a card or an HSM where that is not acceptable.
- **A client does only what its policy allows**, on the keys named in it, within its rate limits; deny by default.
- **Everything is written down before it is answered.** If the audit line cannot be written, the call fails and nothing is returned.
- **A sealed text is bound to its place**: the key name, the version and the context are authenticated.
- **Authenticated, encrypted transport**: TLS 1.3, client certificates and/or signed credentials; secrets only in files with a checked owner and mode, never in the configuration, the environment or a log.
- **Parsers of input that refuse what they do not understand**, each fuzzed ([fuzzing.md](fuzzing.md)); the crypto checked with the Wycheproof vectors ([wycheproof.md](wycheproof.md)), for branches on a secret ([constant-time.md](constant-time.md)), for time that follows a secret ([dudect.md](dudect.md)) and for copies of a secret left in memory ([wipe.md](wipe.md)).
- **A build that someone else can repeat**: the same source built twice gives one file (checked in CI).
- **Approved algorithms only**: P-256 ECDH and ECDSA, AES-GCM, XChaCha20-Poly1305, HKDF and HMAC with SHA-2, ML-KEM-768, RSA (verification, 2048 to 4096 bits).

## Cannot expect

- **Protection from a compromised host.** Whoever is root on the host can read a PIN or a soft key from the memory of the service and drive an unlocked token, and can forge the audit log. Ship the audit log to another machine.
- **Protection from a compromised client beyond its grants**: it can do exactly what its policy allows.
- **Memory that is never swapped.** The design says the secrets are locked in memory; **`mlock` is not done** (not in the code on 2026-12-17). Secrets are wiped after use, not pinned.
- **Availability of the token**: one card is one machine.
- **Side-channel resistance inside the token, or protection from a malicious PKCS#11 module.**
- **A certified module or device**: the project has no FIPS 140-3, PCI HSM or Common Criteria claim.
- **That the code was audited.** It has not been; the libraries it stands on (BearSSL with TLS 1.3, nim-bearssl-tls) say the same of themselves.
- **Confidentiality of a plaintext from the service while it works**: where the service seals and opens, it sees the plaintext for the time of the operation (wiped after use, never logged).
- **Fixes for old releases** beyond what [SECURITY.md](../SECURITY.md) says.
