#!/usr/bin/env python3
"""Constant-time check of the crypto (TIMECOP / ctgrind): Valgrind memcheck over tests/ctgrind/tctgrind.nim.

  python3 tools/ctgrind/run.py [--nim DIR] [--deps DIR]     build, run every case under Valgrind, write the results
  python3 tools/ctgrind/run.py selftest                     test the reading of Valgrind's XML and the known-findings list

Each case marks the secret input of one operation as undefined and runs the operation; Valgrind reports a branch or a
memory address that depends on it. The verdict is read from Valgrind's own XML (never from its text), a finding is dropped
only by an entry of tools/ctgrind/known.json (case, kind and the innermost function), and the run says how many each entry
dropped. A listed entry that dropped nothing is a failure. The case `leaky-equal` is a control (an early-exit comparison): it
MUST be reported, or the harness sees nothing. Results: build/results/tctgrind.xml (JUnit) and build/results/ctgrind-counts.json.
Valgrind has to be installed; when it is not, the run stops and says so (it never passes without it).
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
BUILD = ROOT / "build" / "ctgrind"
RESULTS = ROOT / "build" / "results"
KNOWN = ROOT / "tools" / "ctgrind" / "known.json"
CONTROL = "leaky-equal"
SECRET_KINDS = {"UninitCondition", "UninitValue"}       # a branch, or an address, that depends on the secret


def read_errors(xml_path):
    """The errors of a Valgrind XML file as (kind, innermost function, line text). Raises when the file is not complete."""
    root = ET.parse(xml_path).getroot()
    states = [x.text for x in root.findall("status/state")]       # RUNNING at the start, FINISHED at the end
    if not states or states[-1] != "FINISHED":
        raise ValueError("%s: Valgrind did not finish (no FINISHED status)" % xml_path)
    out = []
    for e in root.iter("error"):
        frame = e.find("stack/frame")
        fn = (frame.findtext("fn") if frame is not None else "") or ""
        line = (frame.findtext("file") or "?") + ":" + (frame.findtext("line") or "?") if frame is not None else "?"
        out.append((e.findtext("kind") or "", fn, line))
    return out


def apply_known(case, errors, entries):
    """Split the errors into those that remain and the count dropped by each entry (index in entries)."""
    kept, dropped = [], {}
    for kind, fn, line in errors:
        hit = None
        for i, k in enumerate(entries):
            if k["case"] == case and kind in SECRET_KINDS and fn == k["function"]:
                hit = i
                break
        if hit is None:
            kept.append((kind, fn, line))
        else:
            dropped[hit] = dropped.get(hit, 0) + 1
    return kept, dropped


def judge(results, entries):
    """results: {case: errors}. Returns (failures: {case: [text]}, dropped total per entry)."""
    failures, total = {}, {i: 0 for i in range(len(entries))}
    for case, errors in results.items():
        kept, dropped = apply_known(case, errors, entries)
        for i, n in dropped.items():
            total[i] += n
        if case == CONTROL:
            if not [1 for k, _, _ in errors if k in SECRET_KINDS]:
                failures[case] = ["the control was not reported: the harness sees nothing"]
        elif kept:
            failures[case] = ["%s in %s (%s)" % (k, f, l) for k, f, l in kept]
    for i, n in total.items():
        if n == 0:
            failures["known.json:%d" % i] = ["the entry for %s in %s dropped nothing: it is stale, remove it" % (entries[i]["case"], entries[i]["function"])]
    return failures, total


def selftest():
    def xml(errors, state="FINISHED"):
        r = ET.Element("valgrindoutput")
        for kind, fn in errors:
            e = ET.SubElement(r, "error")
            ET.SubElement(e, "kind").text = kind
            f = ET.SubElement(ET.SubElement(e, "stack"), "frame")
            ET.SubElement(f, "fn").text = fn
            ET.SubElement(f, "file").text = "x.c"
            ET.SubElement(f, "line").text = "1"
        s = ET.SubElement(r, "status")
        ET.SubElement(s, "state").text = state
        return ET.tostring(r)

    def xml_two(errors, last):
        r = ET.fromstring(xml(errors, "RUNNING"))
        s = ET.SubElement(r, "status")
        ET.SubElement(s, "state").text = last
        return ET.tostring(r)

    entries = [{"case": "a", "function": "f"}]
    with tempfile.TemporaryDirectory() as d:
        def run(case_errors):
            res = {}
            for case, errs in case_errors.items():
                p = pathlib.Path(d) / (case + ".xml")
                p.write_bytes(xml_two(errs, "FINISHED"))
                res[case] = read_errors(p)
            return judge(res, entries)

        ctl = [("UninitCondition", "leak")]
        bad, _ = run({CONTROL: ctl, "a": [("UninitCondition", "f")]})
        assert not bad, bad                                           # the known one is dropped
        bad, _ = run({CONTROL: ctl, "a": [("UninitCondition", "f"), ("UninitCondition", "g")]})
        assert list(bad) == ["a"], bad                                # another function is kept
        bad, _ = run({CONTROL: ctl, "a": [("UninitCondition", "f")], "b": [("UninitValue", "f")]})
        assert list(bad) == ["b"], bad                                # an entry is for its own case only
        bad, _ = run({CONTROL: ctl, "a": [("InvalidRead", "f")]})
        assert "a" in bad and "known.json:0" in bad, bad              # another kind is never dropped; the entry is then stale
        bad, _ = run({CONTROL: [], "a": [("UninitCondition", "f")]})
        assert list(bad) == [CONTROL], bad                            # a control that is not reported
        bad, _ = run({CONTROL: ctl})
        assert list(bad) == ["known.json:0"], bad                     # a stale entry
        p = pathlib.Path(d) / "cut.xml"
        p.write_bytes(xml([], state="RUNNING"))      # only the start, no end: cut
        try:
            read_errors(p)
            raise AssertionError("an unfinished file was accepted")
        except ValueError:
            pass
        p.write_bytes(b"<valgrindoutput>")
        try:
            read_errors(p)
            raise AssertionError("a file that is not closed was accepted")
        except ET.ParseError:
            pass
    print("selftest: ok")


def build(nim, deps):
    BUILD.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    if deps:
        env["NIMHSM_DEPS"] = str(pathlib.Path(deps).resolve())
    exe = str(pathlib.Path(nim).resolve() / "bin" / "nim") if nim else "nim"
    # -d:release as the program is built; -d:useMalloc so that Valgrind sees every allocation; --debugger:native for the lines
    subprocess.run([exe, "c", "--hints:off", "--warnings:off", "-d:release", "-d:useMalloc", "--debugger:native",
                    "--nimcache:" + str(BUILD / "cache"), "-o:" + str(BUILD / "tctgrind"), str(ROOT / "tests/ctgrind/tctgrind.nim")],
                   cwd=ROOT, env=env, check=True)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        return selftest()
    ap = argparse.ArgumentParser()
    ap.add_argument("--nim")
    ap.add_argument("--deps")
    a = ap.parse_args()
    vg = shutil.which("valgrind")
    if vg is None:
        sys.exit("run.py: valgrind is not installed, so the constant-time check did NOT run (install it; it is never skipped)")
    build(a.nim, a.deps)
    exe = str(BUILD / "tctgrind")
    cases = subprocess.run([exe, "list"], capture_output=True, text=True, check=True).stdout.split()
    entries = json.loads(KNOWN.read_text())["entries"]
    results, seconds = {}, {}
    for case in cases:
        xml = BUILD / (case + ".xml")
        xml.unlink(missing_ok=True)
        t = time.time()
        r = subprocess.run([vg, "-q", "--xml=yes", "--xml-file=" + str(xml), "--track-origins=yes", "--", exe, case],
                           capture_output=True, text=True)
        seconds[case] = time.time() - t
        if r.returncode != 0:
            sys.exit("run.py: case %s ended with code %d under Valgrind\n%s" % (case, r.returncode, r.stderr[-2000:]))
        results[case] = read_errors(xml)
        print("%-26s %4d reports, %.1fs" % (case, len(results[case]), seconds[case]), flush=True)
    failures, dropped = judge(results, entries)
    RESULTS.mkdir(parents=True, exist_ok=True)
    suite = ET.Element("testsuite", name="ctgrind", tests=str(len(cases)), failures=str(len([c for c in failures if c in results])))
    for case in cases:
        tc = ET.SubElement(suite, "testcase", classname="ctgrind", name=case, time="%.1f" % seconds[case])
        ET.SubElement(tc, "system-out").text = "%d Valgrind reports" % len(results[case])
        if case in failures:
            ET.SubElement(tc, "failure", message="; ".join(failures[case])[:500])
    for key, why in failures.items():
        if key.startswith("known.json"):
            tc = ET.SubElement(suite, "testcase", classname="ctgrind", name=key)
            ET.SubElement(tc, "failure", message=why[0])
    suite.set("tests", str(len(suite.findall("testcase"))))
    suite.set("failures", str(len(suite.findall("testcase/failure"))))
    ET.ElementTree(suite).write(RESULTS / "tctgrind.xml", encoding="utf-8", xml_declaration=True)
    (RESULTS / "ctgrind-counts.json").write_text(json.dumps({
        "cases": len(cases), "reports": {c: len(e) for c, e in results.items()},
        "dropped": {"%s/%s" % (entries[i]["case"], entries[i]["function"]): n for i, n in dropped.items()}}, indent=1))
    root = ET.parse(RESULTS / "tctgrind.xml").getroot()           # read back: a file that is not closed is a failure
    bad = [c.get("name") for c in root.iter("testcase") if c.find("failure") is not None]
    print("%d cases; dropped by known.json: %s; failed: %s" % (len(cases), {k: v for k, v in dropped.items()}, bad or "none"))
    for k, v in failures.items():
        print("FAILED", k, *v, sep="\n  ")
    sys.exit(1 if failures or bad else 0)


if __name__ == "__main__":
    main()
