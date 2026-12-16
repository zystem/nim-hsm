#!/usr/bin/env python3
"""Fetch the pinned Wycheproof vectors, build tests/wycheproof/twycheproof.nim, run it, read its JUnit XML and counts.

  python3 tools/wycheproof/run.py [--nim DIR] [--deps DIR]

The exit code is the verdict, and the XML is checked as well (a missing or unclosed file is a failure). The counts
(vectors run, accepted, refused, skipped with the reason) are printed from build/results/wycheproof-counts.json.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
BUILD = ROOT / "build"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nim", help="the folder of the Nim toolchain (its bin/nim); default: nim on the PATH")
    ap.add_argument("--deps", help="the folder of the pinned dependencies; default: the packages of ~/.nimble")
    a = ap.parse_args()
    vectors = BUILD / "wycheproof"
    subprocess.run([sys.executable, "-I", str(ROOT / "tools/wycheproof/vectors.py"), "fetch", str(vectors)], check=True)
    env = dict(os.environ)
    if a.deps:
        env["NIMHSM_DEPS"] = str(pathlib.Path(a.deps).resolve())
    nim = str(pathlib.Path(a.nim).resolve() / "bin" / "nim") if a.nim else "nim"
    exe = BUILD / "twycheproof"
    subprocess.run([nim, "c", "--hints:off", "--warnings:off", "-d:release", "-o:" + str(exe), str(ROOT / "tests/wycheproof/twycheproof.nim")],
                   cwd=ROOT, env=env, check=True)
    results = BUILD / "results"
    results.mkdir(parents=True, exist_ok=True)
    for old in (results / "twycheproof.xml", results / "wycheproof-counts.json"):
        old.unlink(missing_ok=True)
    env["NIMHSM_WYCHEPROOF"] = str(vectors)
    env["NIMHSM_RESULTS"] = str(results)
    r = subprocess.run([str(exe)], cwd=ROOT, env=env)
    ok = r.returncode == 0
    try:
        cases = list(ET.parse(results / "twycheproof.xml").getroot().iter("testcase"))
    except (OSError, ET.ParseError) as e:
        sys.exit("run.py: twycheproof.xml is missing or not closed: %s" % e)
    bad = [c.get("name") for c in cases if c.find("failure") is not None or c.find("error") is not None]
    print("%d cases, failed: %s" % (len(cases), bad or "none"))
    try:
        counts = json.loads((results / "wycheproof-counts.json").read_text())
    except (OSError, ValueError) as e:
        sys.exit("run.py: wycheproof-counts.json is missing: %s" % e)
    tot = {k: sum(c[k] for c in counts.values()) for k in ("total", "valid_accepted", "invalid_refused", "acceptable_accepted", "acceptable_refused", "skipped", "failed")}
    print("vectors: %(total)d; valid accepted %(valid_accepted)d, invalid refused %(invalid_refused)d, acceptable accepted %(acceptable_accepted)d / refused %(acceptable_refused)d, skipped %(skipped)d, failed %(failed)d" % tot)
    sys.exit(0 if ok and not bad and cases and tot["failed"] == 0 else 1)


if __name__ == "__main__":
    main()
