# Security policies of the project

Reference. The rules that the maintainers follow for the project's own secrets, its dependencies, its static checks and its collaborators. They are about how the project is run, not about what the program promises: for that see [security-requirements.md](security-requirements.md). Written on 2026-12-17.

Each rule says **what is done today** and **what is not done**. A rule that no tool enforces is a promise of the maintainers, not a check.

## Secrets and credentials of the project

- **What exists.** The project holds no stored secret: the repository has 0 Actions secrets and 0 environments (checked 2026-12-17 with `gh api repos/zystem/nim-hsm/actions/secrets`). The workflows use only the `GITHUB_TOKEN` that GitHub makes for each run. The release signature is keyless (it is bound to the release workflow), so there is no signing key to keep or rotate.
- **Storing.** A secret that a workflow needs is stored as a GitHub Actions secret (or an environment secret), never in the source, a workflow file, a log or an issue. It is given only to the job that needs it, never to a run of a pull request from a fork.
- **Access.** Only the owner of the repository can read or change the settings and the secrets. A collaborator has write access to the code and no access to the settings (see "Collaborators" below).
- **Rotation.** A secret that is added is replaced at least once a year, and at once when a person who knew it leaves or when it may have leaked. The date of each replacement is written in the commit or the issue that records it.
- **Leaks.** GitHub secret scanning and push protection are on (`gh api repos/zystem/nim-hsm`, `security_and_analysis`), so a push that contains a known kind of token is refused. A secret that reached the history is treated as leaked: revoke it first, then clean up.
- **The keys and PINs of a deployment** are the operator's, not the project's: [security-requirements.md](security-requirements.md).
- **Not done.** No second tool scans the history for secrets (the repository had a configuration for one in its sibling project, not here).

## Dependencies: known vulnerabilities and licenses

- **What exists.** The Nim dependencies and the compiler are pinned by commit or by digest in `tools/release/pins.json`, checked by hash when fetched ([building.md](building.md)). Renovate (`renovate.json`) opens pull requests for the GitHub Actions, the Dockerfile images and the tagged sources and images of `pins.json`; it does not read nimble files, so the custom manager reads `pins.json`. The bundled C sources and `nfpm` (which has a SHA-256) are updated by hand.
- **Threshold.** A known vulnerability in a dependency that the program uses and that can be reached is fixed (by updating the pin, or by a change in the code) within the time that [SECURITY.md](../SECURITY.md) gives for the project's own vulnerabilities: 30 days for High and Critical, the next release for the rest. A vulnerability that cannot be reached is written down with the reason, in the changelog, and left.
- **Licenses.** A dependency is accepted only when its license is one that lets the project be MIT-licensed and redistributed (MIT, BSD, Apache-2.0, ISC or alike). A dependency under a license that forbids this, or that has none, is not added.
- **Before a release.** The maintainers read the list of dependencies in `pins.json` against the advisories of each project (BearSSL, nim-bearssl-tls, mlkem-native, the YAML library) and write the result in the release notes. A release with an unfixed, reachable vulnerability is not made.
- **Not done (and stated as Unmet in the OpenSSF baseline answers).** No tool checks a change against these rules on its own: there is no scanner for Nim packages in use, so a pull request that adds a vulnerable dependency is not blocked automatically; the rule is applied by hand, at review and before a release.

## Static analysis findings

- **What exists.** CodeQL does not read Nim, so the static analysis is nim-analyzer (the owner's analyzer of Nim code, run on `src/nimhsm.nim` by `nim-analyzer.yml`, a required check of `main` since 2026-12-30). What runs: nim-analyzer; the compiler's warnings, which are errors in every release build (`WARNINGS_AS_ERRORS` in `tools/release/release.py`); the fuzz targets under AddressSanitizer and UBSan; the Valgrind check for secret-dependent branches; and Scorecard.
- **Threshold.** A finding of any of these that is a security weakness is fixed before the change is merged. A finding that is not exploitable may be left only with a written reason next to it (a comment in the code and a line in the pull request). A warning is not switched off to get green.
- **Not done.** A change is blocked by the compiler warnings and by the required checks of `main` (`test`, `reproducible`, `fuzz`, `fuzz-replay`, `wycheproof`, `ctgrind`, `wipe`, `dco`, `nph`, `nim-analyzer`; read from the rules of `main` on 2026-12-30), and by nothing else; nim-analyzer looks only for the weaknesses its rules know (shell calls, secret comparison, empty `except`, leaks of files and sockets, unchecked results and the like), and only in the code that `src/nimhsm.nim` reaches.

## Collaborators and escalated permissions

- **What exists.** The members and what they can reach are listed in [GOVERNANCE.md](../GOVERNANCE.md). A collaborator is added by the owner, by hand, one by one. In a repository on a personal account GitHub gives a collaborator the **write** role only.
- **Review before access.** Before a person is given write access, the owner reads their earlier contributions (here or elsewhere) and speaks with them. Access to anything beyond the code (the settings, the secrets, the container package, the badge entry, the right to release) is given only after the person has made accepted contributions to the project for some time, and only by the owner's decision, written in `GOVERNANCE.md`.
- **Removal.** Access that is no longer used is removed at once, and `GOVERNANCE.md` is changed in the same step.
- **Not done.** There is no second person with the settings today: that is the "access continuity" gap that `GOVERNANCE.md` states.
