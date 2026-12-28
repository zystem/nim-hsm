# Governance

nim-hsm is a small project with one active author and a second maintainer who has write access. This file says how it is run, so that a contributor knows what to expect, a user knows what the controls are, and what is **not** covered: nearly all the code is written by one person, and only the owner holds the settings.

## Members and roles

| Member | Role | Access to sensitive resources |
|---|---|---|
| `zystem` (the owner of the repository) | maintainer: decides, reviews and merges, makes releases, answers security reports, holds the settings of the repository (the protection of `main`, the security settings, Renovate, the package on ghcr.io when there is one) and the badge entry | admin of the repository |
| `Juliesergienko` | second maintainer: reviews and merges pull requests, creates and closes issues, can push a tag | write access to the repository (no access to the settings, the secrets or the badge entry) |
| contributors | anyone who sends a pull request or an issue | none |

This is the complete list of members with access to sensitive resources (the repository has no other collaborator, checked 2026-12-20 with `gh api repos/zystem/nim-hsm/collaborators`: `zystem` admin, `Juliesergienko` write); it is changed in this file when a permission is granted or removed.

## How the project is run

- **Decisions** are made by the maintainer, in the open: in issues and pull requests, with the reasons in the commit message or in `docs/`.
- **Contributions** come as pull requests and follow [CONTRIBUTING.md](CONTRIBUTING.md).
- **Escalated permissions** (write access, the right to publish releases or packages, access to the settings) are given only to a person who has contributed accepted changes over time and whose identity is known to the owner, and are written in the table above.
- **Releases** are made by the release workflow from a tag that the maintainer creates ([docs/releasing.md](docs/releasing.md)). No release has been made yet.
- **Review of changes**: every change to `main` is a pull request that the automatic checks gate (the list is in [CONTRIBUTING.md](CONTRIBUTING.md)). There is one active author, so there is **no required human approval**: the checks must pass, and the maintainer reads the change. This is a decision of the owner (2026-11-14), written here so that nobody expects otherwise.
- **Security reports** go as in [SECURITY.md](SECURITY.md).

## If one maintainer cannot go on

The project must be able to create and close issues, accept changes and release a version within a week of the loss of either maintainer. What each task needs, and who can do it:

| Task | What it needs | Who can do it |
|---|---|---|
| create and close issues, label and answer | write access | either |
| review and merge a pull request | write access; the checks pass (the ruleset on `main`) | either |
| make a release | write access to push a tag; the steps in [docs/releasing.md](docs/releasing.md); the workflow `release.yml` builds the files and pushes the image with the token of the run, and calls the shared `release-program.yml` of zystem/ci, which signs the files and makes their provenance with its own identity | either; the tag is signed with the key of whoever makes it, and both keys are in [docs/allowed_signers](docs/allowed_signers) (checked for the owner's key on 2026-12-28; not yet run for the second maintainer's key, no tag of hers exists) |
| update the dependencies | Renovate opens the pull requests (GitHub Actions, the Dockerfile images, and the tagged Nim sources and images of `tools/release/pins.json` by a custom manager; the bundled C sources and nfpm, which has a hash, are updated by hand); the checks must pass; merge them | either |
| change the settings of the repository, the rulesets, the security settings, the package, give or take access | admin | the owner only (a personal repository has no role between write and owner) |
| read private vulnerability reports | admin or security manager | the owner only; see [SECURITY.md](SECURITY.md) |

Nothing else is needed: the CI keeps no secret that a person could lose (0 Actions secrets, checked 2026-12-17; the PIN of a card and the keys of a deployment are the operator's, and the release signature is keyless, bound to the workflow), the project has no domain name, and the licence (MIT) lets anyone who has the repository carry on. The pins of the compiler and the dependencies are in `tools/release/pins.json`.

If the **owner** is the one who cannot go on, the second maintainer carries on with write access as above. Taking over the settings, the container package and the badge entry needs the owner's account to be handed over or the repository to be transferred (Settings, Transfer ownership); the owner keeps the arrangement for that in a place the second maintainer can reach. Moving the project to an organisation with two owners would remove this single point; it is not planned or decided.
