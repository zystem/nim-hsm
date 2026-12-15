# Changelog

All notable changes to nim-hsm. The format follows [Keep a Changelog](https://keepachangelog.com/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - not released yet

The first version: hsmgate written again in Nim. It is built to give the same answers as hsmgate (see STATUS.md for what was compared, what was and was not run).

### Added
- The Transit face, the KMS-JSON face (SigV4) and the REST face (OAuth client secret, JWT RS256/PS256), with the sealed formats `ecies2`, `ecies3` and `ecies4`.
- Tokens: `soft` (a key in a file) and `pkcs11` (a card or an HSM through a PKCS#11 module).
- Policy, the audit log (written before the answer goes out, rotation by size, `SIGHUP` to reopen), the admin socket (`/status`, `/unlock`, `/metrics`), metrics.
- Commands `serve`, `check`, `unlock`, `encrypt`, `decrypt`, `ping`, `version`.
- The core of the `ecies5` format (HPKE with ML-KEM-768 and P-256), not used by the service yet.
- Release tooling: a reproducible build in a container from pinned sources, an image, an archive, a deb and an rpm, a bill of materials and checksums (`tools/release/release.py`).

### Not in this version
- The gRPC face. Packages for arm64. `require_fips`. See SPEC.md, "What will differ".
