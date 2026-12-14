#!/usr/bin/env python3
"""ecies5 both ways with Go's crypto/hpke (tools/gohpke, Go 1.26 or later, the standard library only):
 1. Go makes texts (`gohpke vectors`, kept as testdata/vectors/ecies5.json) and nim-hsm opens them: tests/tecies5.nim;
 2. nim-hsm seals texts (tests/tecies5.nim writes build/ecies5-nim.json) and Go opens them: this script.
Needs `go` with a toolchain of 1.27.5 (GOTOOLCHAIN may fetch it; with GOPROXY=off it must be in the module cache) and the run of tests/tecies5.nim first.
Exit status 1 when Go refuses a text of nim-hsm, or does not agree on an invalid one.
"""
import os
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
src = root / "build" / "ecies5-nim.json"
if not src.exists():
    print("run tests/tecies5.nim first: %s is missing" % src)
    sys.exit(2)
env = dict(os.environ, GOFLAGS="-mod=mod", GOPROXY=os.environ.get("GOPROXY", "off"))
r = subprocess.run(["go", "run", ".", "check", str(src)], cwd=root / "tools" / "gohpke", env=env, capture_output=True, text=True, timeout=600)
print(r.stdout, end="")
if r.returncode != 0:
    print(r.stderr[-1500:])
    sys.exit(1)
lines = r.stdout.splitlines()
bad = [l for l in lines if l.endswith("false")]
print("%d lines, %d not as wanted" % (len(lines), len(bad)))
sys.exit(1 if bad or not lines else 0)
