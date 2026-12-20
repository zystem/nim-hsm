#!/usr/bin/env python3
"""Builds and runs the fuzz targets in fuzz/ (clang + libFuzzer + AddressSanitizer + UBSan).

  fuzz.py build [--nim DIR] [--deps DIR] [TARGET...]   build the targets (all by default) into build/fuzz/
  fuzz.py run [--seconds N] [--nim DIR] [--deps DIR] [TARGET...]   replay the corpus and the saved crashes, then fuzz N seconds each (default 0: replay only)
  fuzz.py cflite                       build for ClusterFuzzLite (called by .clusterfuzzlite/build.sh): the compiler, the flags,
                                       the engine and the output folder come from CC, CFLAGS, LIB_FUZZING_ENGINE and OUT; the seed corpora are zipped there

The verdict of a target is the exit code of libFuzzer and the files it leaves as artifacts (crash-*, leak-*, oom-*,
timeout-*), never the text it prints. The result is JUnit XML in build/fuzz/fuzz.xml, which is read back and checked
(a missing or unclosed file is a failure). The corpus that grew in a run is kept in build/fuzz/work/<name>/, the
crashes in build/fuzz/crash/; a crash is mended in the code and its input is added to fuzz/corpus/<name>/.
Leak detection is on and nothing is suppressed. The target names are the files fuzz/f*.nim.
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import time
import zipfile
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "build" / "fuzz"
SANITIZE = "fuzzer-no-link,address,undefined"
LINK = "fuzzer,address,undefined"


def targets():
    return sorted(p.stem for p in (ROOT / "fuzz").glob("f*.nim"))


def corpus_name(target):
    return target[1:]


def build_env(deps):
    env = dict(os.environ)
    if deps:
        env["NIMHSM_DEPS"] = str(pathlib.Path(deps).resolve())   # config.nims then takes the pinned sources
    return env


def build(names, nim=None, deps=None, cache=None):
    """cache: the folder for the compiler's caches (default build/fuzz/cache of the checkout)."""
    cache_root = pathlib.Path(cache) if cache else OUT / "cache"
    exe = str(pathlib.Path(nim) / "bin" / "nim") if nim else "nim"
    for t in names:
        cmd = [exe, "c", "--cc:clang", "--noMain:on", "-d:useMalloc", "-d:release", "--debugger:native",
               "-t:-fsanitize=" + SANITIZE, "-l:-fsanitize=" + LINK,
               "--nimcache:" + str(cache_root / "nimcache" / t), "-o:" + str(OUT / t), str(ROOT / "fuzz" / (t + ".nim"))]
        print("+", *cmd, flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT, env=build_env(deps))


def need(name):
    v = os.environ.get(name, "")
    if not v:
        raise SystemExit("%s is not set" % name)
    return v


def cflite():
    cc, cflags, engine, out = need("CC"), need("CFLAGS"), need("LIB_FUZZING_ENGINE"), pathlib.Path(need("OUT"))
    nim = os.environ.get("NIM_BIN", "nim")
    for t in targets():
        cmd = [nim, "c", "--cc:clang", "--clang.exe:" + cc, "--clang.linkerexe:" + cc, "--noMain:on", "-d:useMalloc", "-d:release",
               "--debugger:native", "--passC:" + cflags, "--passL:" + cflags + " " + engine,
               "--nimcache:" + str(OUT / "cache" / t), "-o:" + str(out / t), str(ROOT / "fuzz" / (t + ".nim"))]
        print("+", *cmd, flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT)
        with zipfile.ZipFile(out / (t + "_seed_corpus.zip"), "w") as z:
            for f in sorted((ROOT / "fuzz" / "corpus" / corpus_name(t)).glob("*")):
                z.write(f, f.name)


def run_one(t, seconds):
    name = corpus_name(t)
    work = OUT / "work" / name
    crash = OUT / "crash"
    work.mkdir(parents=True, exist_ok=True)
    crash.mkdir(parents=True, exist_ok=True)
    for f in (ROOT / "fuzz" / "corpus" / name).glob("*"):
        shutil.copy2(f, work / f.name)
    for f in crash.glob(t + "-*"):         # a crash that was saved before is replayed too
        shutil.copy2(f, work / ("saved-" + f.name))
    before = {f.name for f in crash.glob(t + "-*")}
    cmd = [str(OUT / t), "-timeout=10", "-print_final_stats=1", "-artifact_prefix=" + str(crash) + "/" + t + "-"]
    cmd += ["-max_total_time=%d" % seconds] if seconds > 0 else ["-runs=0"]
    cmd += [str(work)]
    start = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env={"ASAN_OPTIONS": "detect_leaks=1"})
    took = time.time() - start
    new = sorted(f.name for f in crash.glob(t + "-*") if f.name not in before)
    runs = 0
    for line in p.stderr.splitlines():     # libFuzzer's final stats are `key: value` lines made to be read by programs
        if line.startswith("stat::number_of_executed_units:"):
            runs = int(line.split(":")[-1])
    ok = p.returncode == 0 and not new
    return {"target": t, "ok": ok, "seconds": took, "runs": runs, "crashes": new, "code": p.returncode,
            "tail": "\n".join(p.stderr.splitlines()[-25:])}


def write_xml(results, path):
    suite = ET.Element("testsuite", name="fuzz", tests=str(len(results)),
                       failures=str(sum(not r["ok"] for r in results)), time="%.1f" % sum(r["seconds"] for r in results))
    for r in results:
        case = ET.SubElement(suite, "testcase", classname="fuzz", name=r["target"], time="%.1f" % r["seconds"])
        ET.SubElement(case, "system-out").text = "executed units: %d" % r["runs"]
        if not r["ok"]:
            f = ET.SubElement(case, "failure", message="exit code %d, new artifacts: %s" % (r["code"], ", ".join(r["crashes"]) or "none"))
            f.text = r["tail"]
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def check_xml(path, expected):
    root = ET.parse(path).getroot()        # raises when the file is missing or not closed
    cases = root.findall("testcase")
    if len(cases) != expected:
        raise SystemExit("%s: %d test cases, %d expected" % (path, len(cases), expected))
    return [c.get("name") for c in cases if c.find("failure") is not None]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--nim", help="the folder of the Nim toolchain (its bin/nim); default: nim on the PATH")
    b.add_argument("--deps", help="the pinned sources made by tools/release/release.py deps (NIMHSM_DEPS)")
    b.add_argument("targets", nargs="*")
    r = sub.add_parser("run")
    r.add_argument("--seconds", type=int, default=0)
    r.add_argument("--nim")
    r.add_argument("--deps")
    r.add_argument("targets", nargs="*")
    sub.add_parser("cflite")
    a = ap.parse_args()
    if a.cmd == "cflite":
        cflite()
        return
    names = a.targets or targets()
    unknown = [n for n in names if n not in targets()]
    if unknown:
        raise SystemExit("unknown target: " + ", ".join(unknown))
    OUT.mkdir(parents=True, exist_ok=True)
    if a.cmd == "build":
        build(names, a.nim, a.deps)
        return
    build(names, a.nim, a.deps)            # a run builds first: the targets are the ones of this tree
    results = []
    for t in names:
        res = run_one(t, a.seconds)
        results.append(res)
        print("%-5s %-10s %8d runs %6.1f s%s" % ("ok" if res["ok"] else "FAIL", t, res["runs"], res["seconds"],
                                                  "" if res["ok"] else "  " + ", ".join(res["crashes"])), flush=True)
    xml = OUT / "fuzz.xml"
    write_xml(results, xml)
    failed = check_xml(xml, len(names))
    print("%d targets, %d failed; result in %s" % (len(names), len(failed), xml))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
