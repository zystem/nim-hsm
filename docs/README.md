# Documents

| Page | Kind | For |
|---|---|---|
| [install.md](install.md) | how-to | install the packages, the image or the archive, and check what you downloaded |
| [releasing.md](releasing.md) | how-to | build the program from the pins, make and check a release |
| [building.md](building.md) | how-to | build from source, the quick start of a developer |
| [upgrading.md](upgrading.md) | how-to and reference | what an upgrade is, from hsmgate and between versions |
| [architecture.md](architecture.md) | explanation | the parts, the path of a request, the trust boundaries |
| [security-requirements.md](security-requirements.md) | reference | what a user can and cannot expect, in security |
| [security-policies.md](security-policies.md) | reference | the project's own rules: its secrets, its dependencies, its static findings, its collaborators |
| [threat-model.md](threat-model.md) | explanation | assets, attackers, what is out of scope, known weaknesses |
| [assurance-case.md](assurance-case.md) | explanation | why the security requirements are met, with the evidence |
| [roadmap.md](roadmap.md) | explanation | what is planned and not planned |
| [fuzzing.md](fuzzing.md) | how-to and reference | run the fuzz targets, add one, read the results |
| [wycheproof.md](wycheproof.md) | how-to and reference | run the Wycheproof vectors, the decisions on them, what was skipped |
| [constant-time.md](constant-time.md) | how-to and reference | the constant-time check under Valgrind, what is run, which findings are dropped and why |
| [wipe.md](wipe.md) | how-to and reference | the check that no copy of a secret stays in memory after an operation, what it covers |
| [dudect.md](dudect.md) | how-to and reference | the statistical timing test of the crypto, its controls, where the long run is made |
| `../CONTRIBUTING.md`, `../GOVERNANCE.md`, `../CODE_OF_CONDUCT.md` | reference | how to contribute, who decides, conduct |
| `../README.md` | tutorial (the try-it) and overview | the first run, the ways to install, words |
| `../SPEC.md` | explanation | what nim-hsm is meant to do and how it differs from hsmgate |
| `../STATUS.md` | reference | what was done, run and not run |

No reference pages for the configuration or the audit fields yet: they are hsmgate's (`docs/configuration.md` there); a difference is in `SPEC.md`.
