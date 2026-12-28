# Roadmap

What is planned, so that a contributor knows what to expect. It is the plan of the maintainer, not a promise; the state of each item is in [STATUS.md](../STATUS.md). The full order of work and what each phase is done when is in [SPEC.md](../SPEC.md), "The order of work".

## Next (the next twelve months)

| Item | Done when |
|---|---|
| **The first release `v0.1.0`** (done 2026-12-20; the current one is `v0.1.1`) | the release workflow makes the archive, the deb and rpm packages, the image on ghcr.io and the signatures from a tag, and someone who is not the author can verify them ([releasing.md](releasing.md)) |
| **The gRPC face** | the face runs on a listener of its own (`h2` only) and passes the same suite as the other faces; not built |
| **`ecies5` in the service** | the hybrid KEM sealed format is in the Transit and KMS faces and opens both ways with hsmgate; the core is done, the service part is not |
| **arm64** | packages and the image for arm64, and the checks run there (none of them has run on arm64) |
| **More checks** | fuzz targets for the JSON bodies, `ecies5` and the PKCS#11 answers; the PKCS#11 mechanisms against a software token with the Wycheproof vectors; the long fuzz and timing runs on CiNim (weekly fuzz run, from 2026-12-27) as well as on GitHub |
| **The badge** | the OpenSSF Best Practices badge at Silver, and the three baseline levels, kept true ([OpenSSF page](https://www.bestpractices.dev/en/projects/18316)) |

## Not planned

- A FIPS 140-3 mode (`require_fips`): there is no validated module for BearSSL; the setting is refused at start.
- Platforms other than Linux (amd64 first).
- Experimental post-quantum suites, until there is a published specification and a test vector that is not ours (the rules are in [SPEC.md](../SPEC.md), "Post-quantum").
