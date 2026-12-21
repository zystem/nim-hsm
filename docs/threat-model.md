# Threat model

Explanation. What nim-hsm protects, from whom, and what it leaves to the operator. The list of what a user can expect is [security-requirements.md](security-requirements.md). This model is the maintainer's reading of the design; it has **not** been reviewed by anyone else.

## Assets

| Asset | Where it is | Why it matters |
|---|---|---|
| The private key of a token | on a card or an HSM (`pkcs11`), or in a file (`soft`) | whoever has it opens everything sealed to it and signs as the owner |
| The PIN of a card | typed by the operator into the admin socket or read from a file; held in memory while the token is unlocked | with it, anyone on the host can drive the card |
| The plaintext of a value, for the time of an operation | memory of the service | the service seals and opens on some faces, so it sees it |
| The policy and the credentials (client secrets, signing keys) | files of the operator | they decide who may use which key |
| The audit log | a file, written before the answer | the record of who did what |
| The program the user runs | the release files | a changed program holds all of the above |

## Attackers

| Attacker | Can | Counter |
|---|---|---|
| A peer with no credential | send bytes to the listener | TLS 1.3 with a required client certificate; a request is parsed only after the handshake; every parser is strict, limited and fuzzed |
| A network attacker | read, change, replay what passes | TLS 1.3; a signed request carries a time and is refused outside a window (SigV4); a sealed text is bound to key, version and context |
| A client with a valid credential | ask for what it should not | policy: deny by default, grants per key, operation and context, rate limits; one answer for "missing" and "forbidden" |
| A client that sends hostile input | crash or confuse the parser | strict parsers; size limits; the gate answers `busy` when its line is full; Nim's range checks and `--panics:on` |
| Someone who steals a card | use it | the PIN; the card's own retry counter |
| Someone who steals a disk or an image of the service | read key material | a card holds no key in the image; a `soft` key file is protected by the file's mode only (use a card where that is not enough) |
| A malicious update or dependency | change the program | pinned compiler and sources by hash and commit; a build repeated twice must give one file; Renovate for the workflows and the pins. **No release is signed yet** |
| A malicious or faulty library | leak a secret in time, branches or memory | the crypto checks of [constant-time.md](constant-time.md), [dudect.md](dudect.md) and [wipe.md](wipe.md); BearSSL's own design |

## Out of scope (the operator's job)

- **A compromised host**: root can read the PIN and a soft key from memory, and rewrite the audit log. Ship the log to another machine; do not run the service where untrusted code runs.
- **The issuing of client certificates** and the CA that signs them: nim-hsm has no `ca` command.
- **Backup and loss of a card**: a card that is lost with no backup loses what was sealed to it.
- **The PKCS#11 module**: it runs in the service's process and is trusted.

## Known weaknesses

- No `mlock`: secrets can be swapped to disk (the host should have no swap, or an encrypted one).
- The libraries (BearSSL with TLS 1.3, nim-bearssl-tls) are not audited and are version 0.x.
- One active author and a second maintainer with write access: nearly all changes are written by one person, and no human approval is required before a merge ([GOVERNANCE.md](../GOVERNANCE.md)).
- Checks that did not run: arm64, the whole service under the timing and wipe checks (only the crypto wrappers are covered), HTTP buffers and JSON bodies in the wipe check.
