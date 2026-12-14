#!/usr/bin/env python3
"""Builds and runs every program of tests/, then reads the JUnit XML each one wrote.

The exit code is the verdict, and the XML is checked as well: a result file that is missing or
not closed is a failure even when the exit code is 0.
"""
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parent.parent
out = root / "build"
results = out / "results"
results.mkdir(parents=True, exist_ok=True)
for old in results.glob("*.xml"):
    old.unlink()
failed = False
total = 0
for src in sorted((root / "tests").glob("t[a-z]*.nim")):
    if src.name == "testlib.nim":
        continue
    exe = out / src.stem
    b = subprocess.run(["nim", "c", "--hints:off", "--warnings:off", f"-o:{exe}", str(src)],
                       cwd=root, capture_output=True, text=True)
    if b.returncode != 0:
        print(f"BUILD FAILED {src.name}\n{b.stdout}{b.stderr}")
        failed = True
        continue
    r = subprocess.run([str(exe)], cwd=root, capture_output=True, text=True,
                       env={"NIMHSM_RESULTS": str(results), "PATH": "/usr/bin:/bin", "HOME": str(pathlib.Path.home())})
    xml = results / f"{src.stem}.xml"
    if r.returncode != 0:
        print(f"FAIL (exit {r.returncode}) {src.name}\n{r.stdout[-2000:]}{r.stderr[-1000:]}")
        failed = True
    try:
        tree = ET.parse(xml)
    except (OSError, ET.ParseError) as e:
        print(f"FAIL {src.name}: result file {xml.name} missing or not closed: {e}")
        failed = True
        continue
    cases = list(tree.getroot().iter("testcase"))
    bad = [c.get("name") for c in cases if c.find("failure") is not None or c.find("error") is not None]
    total += len(cases)
    print(f"{'FAIL' if bad else 'ok  '} {src.name}: {len(cases)} cases" + (f", failed: {bad}" if bad else ""))
    if bad or not cases:
        failed = True
print(f"{total} cases")
sys.exit(1 if failed else 0)
