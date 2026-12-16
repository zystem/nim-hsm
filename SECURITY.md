# Security policy

nim-hsm stands in front of a key token, so a report of a weakness is welcome and is read first.

## Reporting

- Use GitHub's private vulnerability reporting for this repository: <https://github.com/zystem/nim-hsm/security/advisories/new> (Security → Report a vulnerability).
- Do not put details of an unfixed problem into a public issue.
- Say what you saw, on which commit, and how to see it again; a failing test is the best report.

## What to expect

- Acknowledgement within 7 days; an assessment (confirmed, not reproducible, not a vulnerability) within 14 days.
- A confirmed problem is fixed and tested first. For High and Critical severity the target is a release within 30 days; for the rest, the next release.
- Disclosure after the fix is released, or after 90 days from the report if no fix is possible, whichever is first (earlier by agreement). It is written in `CHANGELOG.md` and in a GitHub security advisory, with the reporter named if they wish.

## What is supported

The latest release and the head of `main`. There is no release yet (see `CHANGELOG.md`); an earlier release does not get a fix: update to the latest.

## Verifying what you download

See "Check what you downloaded" in [docs/install.md](docs/install.md) (checksums, the signature, the bill of materials). The dependencies are pinned by commit in `tools/release/pins.json`.
