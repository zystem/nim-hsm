#!/usr/bin/env python3
"""dudect: a statistical test of the timing of the crypto (tests/dudect/tdudect.nim).

  python3 tools/dudect/run.py --seconds N [--cases a,b] [--nim DIR] [--deps DIR]     build, run each case for N seconds
  python3 tools/dudect/run.py selftest                                               test the verdicts

For each case the program times one operation on two classes of input (a fixed secret, a random one), in a random order, and
prints one JSON line: how long it really ran, how many measurements each class has, and the largest |t| of a Welch t-test over
the whole set and over sets cut at percentiles. |t| above 10 is a leak and fails the case. Two controls: `leaky-equal` (an early-exit
comparison) MUST be above 10, and `null` (both classes are the same distribution) must NOT be: a control that does not behave means
the run is not trustworthy and fails. The hours of a run are the sum of what the programs measured themselves, never a deadline.
A long run is for GitHub Actions or Buildbot (.github/workflows/dudect.yml), never for a laptop; a short one (under half an hour) may
run here. Results: build/results/tdudect.xml (JUnit) and build/results/dudect-counts.json.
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
RESULTS = BUILD / "results"
THRESHOLD = 10.0
MUST_LEAK, MUST_NOT = "leaky-equal", "null"
# A case with a third class (`nullPair` in tdudect.nim) times random against random in the same chunks, so in the same hour and on the same
# machine, and reports it as null_t_max. It must NOT show a difference: if it does, the method is too noisy for that operation then and the
# result of the case proves nothing.
KNOWN = {e["case"]: e["why"] for e in json.loads((ROOT / "tools/dudect/known.json").read_text())["entries"]}


def verdict(case, t_max, null_t_max=None):
    """None when the case is as it must be, else the reason."""
    leak = abs(t_max) > THRESHOLD
    if null_t_max is not None and abs(null_t_max) > THRESHOLD:
        return "its own null control (random against random, timed in the same chunks) shows a difference (|t| = %.1f): too noisy to trust, the result (|t| = %.1f) proves nothing" % (abs(null_t_max), abs(t_max))
    if case in KNOWN:
        return None if leak else "the known difference of tools/dudect/known.json does not show (|t| = %.1f): the entry is stale, remove it" % abs(t_max)
    if case == MUST_LEAK:
        return None if leak else "the control did not show a leak (|t| = %.1f): the test sees nothing" % abs(t_max)
    if case == MUST_NOT:
        return "the null control shows a difference (|t| = %.1f): the run is too noisy to trust" % abs(t_max) if leak else None
    return "|t| = %.1f above %.0f: the time depends on the secret" % (abs(t_max), THRESHOLD) if leak else None


def cpu_model():
    """The model of the processor (the first `model name` line of /proc/cpuinfo), or the reason it is not known: a result depends on it."""
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith(("model name", "Model", "Hardware")):
                return line.split(":", 1)[1].strip()
        return "unknown: no model line in /proc/cpuinfo"
    except OSError as e:
        return "unknown: %s" % e


def selftest():
    assert verdict("x", 3.0) is None
    assert verdict("x", -12.0) is not None                  # a negative t is a leak too
    assert verdict("x", 10.0) is None and verdict("x", 10.01) is not None
    assert verdict(MUST_LEAK, 500.0) is None and verdict(MUST_LEAK, 2.0) is not None
    assert verdict(MUST_NOT, 2.0) is None and verdict(MUST_NOT, 40.0) is not None
    assert verdict("x", 30.0, 2.0) is not None and verdict("x", 3.0, 2.0) is None   # a leak with a clean null control is a leak
    assert verdict("x", 3.0, -40.0) is not None and verdict("x", 30.0, -40.0) is not None   # a noisy null control fails the case, either way
    KNOWN["k"] = "why"
    assert verdict("k", 50.0) is None and verdict("k", 2.0) is not None      # a known difference must still show
    del KNOWN["k"]
    assert cpu_model()
    print("selftest: ok")


def check_matrix():
    """Every case of the program is in the matrix of the long-run workflow (the controls are added by this script itself)."""
    src = (ROOT / "tests/dudect/tdudect.nim").read_text()
    wf = (ROOT / ".github/workflows/dudect.yml").read_text()
    import re
    cases = set(re.findall(r'Case\(\s*name: "([^"]+)"', src)) - {MUST_LEAK, MUST_NOT}
    m = re.search(r"case: \[([^\]]*)\]", wf)
    if m is None:
        sys.exit("check-matrix: no `case: [...]` in .github/workflows/dudect.yml")
    listed = {x.strip() for x in m.group(1).split(",") if x.strip()}
    if cases != listed:
        sys.exit("check-matrix: the cases of tdudect.nim and the matrix differ: only in the program %s, only in the workflow %s" %
                 (sorted(cases - listed), sorted(listed - cases)))
    print("check-matrix: ok (%d cases)" % len(cases))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        return selftest()
    if len(sys.argv) > 1 and sys.argv[1] == "check-matrix":
        return check_matrix()
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, required=True, help="seconds for each case")
    ap.add_argument("--cases", help="comma separated; default: all (the two controls are always added)")
    ap.add_argument("--nim")
    ap.add_argument("--deps")
    a = ap.parse_args()
    env = dict(os.environ)
    if a.deps:
        env["NIMHSM_DEPS"] = str(pathlib.Path(a.deps).resolve())
    nim = str(pathlib.Path(a.nim).resolve() / "bin" / "nim") if a.nim else "nim"
    exe = str(BUILD / "tdudect")
    BUILD.mkdir(exist_ok=True)
    subprocess.run([nim, "c", "--hints:off", "--warnings:off", "-d:release", "--nimcache:" + str(BUILD / "cache-tdudect"),
                    "-o:" + exe, str(ROOT / "tests/dudect/tdudect.nim")], cwd=ROOT, env=env, check=True)
    every = subprocess.run([exe, "list"], capture_output=True, text=True, check=True).stdout.split()
    want = a.cases.split(",") if a.cases else every
    for c in (MUST_LEAK, MUST_NOT):
        if c not in want:
            want.insert(0, c)
    unknown = [c for c in want if c not in every]
    if unknown:
        sys.exit("run.py: unknown case(s): %s" % unknown)
    rows = []
    for case in want:
        out = subprocess.run([exe, case, str(a.seconds)], capture_output=True, text=True, check=True).stdout
        r = json.loads(out.strip().splitlines()[-1])
        r["why"] = verdict(case, r["t_max"], r.get("null_t_max"))
        rows.append(r)
        nul = "".join("  %s |t| %.2f" % (nm, abs(r[nm + "_t_max"])) for nm in ("null", "ab", "br") if nm + "_t_max" in r)
        print("%-24s |t| max %9.2f (raw %8.2f)  n=%d+%d  %.0fs%s  %s" % (case, abs(r["t_max"]), abs(r["t_raw"]), r["n0"], r["n1"],
              r["elapsed_s"], nul, r["why"] or "ok"), flush=True)
    suite = ET.Element("testsuite", name="dudect", tests=str(len(rows)), failures=str(sum(1 for r in rows if r["why"])))
    for r in rows:
        tc = ET.SubElement(suite, "testcase", classname="dudect", name=r["case"], time="%.1f" % r["elapsed_s"])
        ET.SubElement(tc, "system-out").text = json.dumps({k: v for k, v in r.items() if k not in ("case", "elapsed_s", "why")})
        if r["why"]:
            ET.SubElement(tc, "failure", message=r["why"])
    RESULTS.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(RESULTS / "tdudect.xml", encoding="utf-8", xml_declaration=True)
    hours = sum(r["elapsed_s"] for r in rows) / 3600
    (RESULTS / "dudect-counts.json").write_text(json.dumps({"hours_measured": hours, "threshold": THRESHOLD, "cpu": cpu_model(), "cases": rows}, indent=1))
    root = ET.parse(RESULTS / "tdudect.xml").getroot()
    failed = [c.get("name") for c in root.iter("testcase") if c.find("failure") is not None]
    print("%d cases, %.3f hours measured by the programs; failed: %s" % (len(rows), hours, failed or "none"))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
