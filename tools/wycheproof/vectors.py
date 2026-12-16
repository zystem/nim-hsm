#!/usr/bin/env python3
"""The Wycheproof test vectors (https://github.com/C2SP/wycheproof, JSON only), pinned by commit and checked by SHA-256.

  vectors.py fetch DIR     download the pinned files into DIR (a file that is there and has the pinned hash is kept)
  vectors.py verify DIR    check every file of DIR against the pins

The hashes in pins.json were taken on 2026-12-16 from a download of the commit named there (the vectors are data, the hash says they are the same ones every time).
"""
import hashlib
import json
import pathlib
import sys
import urllib.request

PINS = json.loads((pathlib.Path(__file__).resolve().parent / "pins.json").read_text())


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(dest):
    dest.mkdir(parents=True, exist_ok=True)
    for name, want in PINS["files"].items():
        p = dest / name
        if p.exists() and sha256(p) == want:
            continue
        url = "https://raw.githubusercontent.com/C2SP/wycheproof/%s/%s/%s" % (PINS["commit"], PINS["directory"], name)
        req = urllib.request.Request(url, headers={"User-Agent": "nim-hsm-vectors"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            sys.exit("vectors.py: %s has SHA-256 %s, the pin says %s" % (url, got, want))
        p.write_bytes(data)
        print("fetched", name)


def verify(dest):
    bad = [n for n, want in PINS["files"].items() if not (dest / n).exists() or sha256(dest / n) != want]
    if bad:
        sys.exit("vectors.py: missing or changed: " + ", ".join(bad))
    print("%d files, all as pinned (commit %s)" % (len(PINS["files"]), PINS["commit"]))


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("fetch", "verify"):
        sys.exit(__doc__)
    dest = pathlib.Path(sys.argv[2])
    (fetch if sys.argv[1] == "fetch" else verify)(dest)
    if sys.argv[1] == "fetch":
        verify(dest)


if __name__ == "__main__":
    main()
