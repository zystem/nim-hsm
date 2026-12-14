#!/usr/bin/env python3
"""Runs hsmgate's black-box suite (the `conformance` module of hsmgate, PR 164) against nimhsm.

Needs HSMGATE_CONFORMANCE (the directory of that module), NIMHSM_BIN (a built nimhsm) and Go.
The result is JUnit XML in build/conformance.xml, checked with the suite's own -verify (which
reads it with a parser). The exit code is the suite's.
"""
import os
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
suite = pathlib.Path(os.environ["HSMGATE_CONFORMANCE"])
nimhsm = os.environ["NIMHSM_BIN"]
out = root / "build"
out.mkdir(exist_ok=True)
exe = out / "conformance"
xml = out / "conformance.xml"

b = subprocess.run(["go", "build", "-buildvcs=false", "-o", str(exe), "."], cwd=suite)
if b.returncode != 0:
    sys.exit(2)
r = subprocess.run([str(exe), "-bin", nimhsm, "-vectors", str(root / "testdata/vectors/ecies2.json"),
                    "-junit", str(xml)], cwd=suite)
v = subprocess.run([str(exe), "-verify", str(xml)], cwd=suite)
sys.exit(r.returncode or v.returncode)
