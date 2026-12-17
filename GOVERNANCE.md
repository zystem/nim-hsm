# Governance

nim-hsm is a small project run by one maintainer. This file says how it is run, so that a contributor knows what to expect, a user knows what the controls are, and what is **not** covered: with one maintainer, the project cannot go on by itself if that person cannot.

## Members and roles

| Member | Role | Access to sensitive resources |
|---|---|---|
| `zystem` (the owner of the repository) | maintainer: decides, reviews and merges, makes releases, answers security reports, holds the settings of the repository (the protection of `main`, the security settings, Dependabot, the package on ghcr.io when there is one) and the badge entry | admin of the repository |
| contributors | anyone who sends a pull request or an issue | none |

This is the complete list of members with access to sensitive resources (the repository has no other collaborator, checked 2026-12-17 with `gh api repos/zystem/nim-hsm/collaborators`); it is changed in this file when a permission is granted or removed.

## How the project is run

- **Decisions** are made by the maintainer, in the open: in issues and pull requests, with the reasons in the commit message or in `docs/`.
- **Contributions** come as pull requests and follow [CONTRIBUTING.md](CONTRIBUTING.md).
- **Escalated permissions** (write access, the right to publish releases or packages, access to the settings) are given only to a person who has contributed accepted changes over time and whose identity is known to the owner, and are written in the table above.
- **Releases** are made by the release workflow from a tag that the maintainer creates ([docs/releasing.md](docs/releasing.md)). No release has been made yet.
- **Review of changes**: every change to `main` is a pull request that the automatic checks gate (the list is in [CONTRIBUTING.md](CONTRIBUTING.md)). There is one active author, so there is **no required human approval**: the checks must pass, and the maintainer reads the change. This is a decision of the owner (2026-11-14), written here so that nobody expects otherwise.
- **Security reports** go as in [SECURITY.md](SECURITY.md).

## If the maintainer cannot go on

**Not covered.** The settings, the container package and the badge entry are held by the owner's account only; no other person can merge, release or close issues. The project has no second maintainer yet. What exists to help whoever takes over: the licence (MIT) lets anyone fork the repository; the build, release and checks are scripts and workflows in the repository, with no secret that a person could lose (the keys and PINs of a deployment are the operator's, and the release signature is keyless, bound to the workflow); the pins of the compiler and the dependencies are in `tools/release/pins.json`.

A second maintainer with write access, and a rule for taking over the settings, are to be decided by the owner and written here.
