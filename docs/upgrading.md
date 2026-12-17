# Upgrading nim-hsm

How-to and reference. **There is no release yet** ([CHANGELOG.md](../CHANGELOG.md)), so there is nothing to upgrade from. This page says what an upgrade will be and what to do today with the head of `main`.

## From hsmgate

nim-hsm gives the same answers as hsmgate where [SPEC.md](../SPEC.md) says it does, and differs where its table "What will differ" says so. Read that table before replacing hsmgate: it lists, for example, the TLS groups, the YAML rules, the resumption of TLS sessions and the RSA key size limit. A text sealed by one opens in the other for `ecies2`, `ecies3` and `ecies4`. Not in this version: the gRPC face, `ecies5` in the service, `require_fips`, packages for arm64.

## From a build of `main`

- **The configuration** is read strictly: a field that a newer version renames is an error at `nimhsm check`, never ignored. Run `nimhsm check -config FILE` with the new program before you restart.
- **A reload** (`systemctl reload nimhsm`, a `SIGHUP`) takes a new configuration without a restart; a file that does not load is refused as a whole and the old one stays. A change that needs a restart is refused with a word about it.
- **A restart** locks a card again: the PIN is typed again with `nimhsm unlock` (or read from its file).
- **Keys**: a key version stays valid for what was sealed with it; add a version and keep the old one for as long as there are texts to open.

## Security fixes

A fixed vulnerability is written in `CHANGELOG.md` and in a GitHub security advisory ([SECURITY.md](../SECURITY.md)). Only the latest release and the head of `main` get fixes: update to the latest.

What was run: not run; there is no released version to upgrade between.
