#!/usr/bin/env python3
"""The one entry point for fuzzing nim-hsm: every runner (Buildbot, CiNim, the pull request check, a person) calls it the same way.

  python3 -I tools/fuzz.py --seconds N --corpus DIR --crashes DIR --junit FILE [--cache DIR] [--nim DIR] [--deps DIR] [TARGET...]
  python3 -I tools/fuzz.py cflite        for ClusterFuzzLite (called by .clusterfuzzlite/build.sh)

It builds the targets of fuzz/ itself (clang, libFuzzer, AddressSanitizer and UBSan: tools/fuzz/fuzz.py has the compiler line) and divides N
seconds among them, equally. It needs no network and no token: the Nim compiler and the pinned sources come from --nim and --deps (what
`tools/release/release.py toolchain` and `deps` make), or from the PATH and NIMHSM_DEPS. With neither --deps nor NIMHSM_DEPS the script fetches
the pinned sources once (`release.py deps`, needs git and the network, before any fuzzing) into --cache/deps/<hash of pins.json>; the compiler's caches go to --cache/nimcache.

  --corpus DIR   a folder that outlives the run: DIR/<target>/ for each target. When a target's folder is empty the seed corpus of the
                 repository (fuzz/corpus/<name>/) is copied in. At the end the corpus is merged (libFuzzer -merge=1) so that it does not
                 grow without end; DIR/<target>/ holds the merged one.
  --cache DIR    a folder for what can be made again (the pinned sources, the compiler's caches, the merge): it outlives the run but may be wiped
                 at any time. Default: build/fuzz/cache of the checkout. Fetching is done before the fuzzing starts, never during it.
  --crashes DIR  each failing input goes to DIR/<target>/. The saved crashes and the corpus are replayed first: a crash that was mended
                 stays mended, and one that was not fails the target again.
  --junit FILE   one test case for each target, with the properties seconds_requested, seconds_measured, execs and corpus_files.
                 A crash is a failure; a target that did not run is an error.

Exit 0 only when no target failed and each one measured at least 90 % of its seconds (a target is measured by its own fuzzing time, not
by the wall clock of the run). With --seconds 0 only the replay runs. Before an ASan run it stops when vm.mmap_rnd_bits is above 28
(an old libasan crashes at start with AddressSanitizer:DEADLYSIGNAL then); where the value cannot be read, the JUnit file says so.
"""
import argparse
import hashlib
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIN_SHARE = 0.9


def load_runner():
    """tools/fuzz/fuzz.py (the compiler line, the targets, the ClusterFuzzLite build), loaded by its path: -I puts no folder on sys.path."""
    spec = importlib.util.spec_from_file_location("nimhsm_fuzz_runner", ROOT / "tools" / "fuzz" / "fuzz.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def mmap_rnd_bits():
    """The value of vm.mmap_rnd_bits, or None when it cannot be read (the file may be readable by root only)."""
    try:
        return int(pathlib.Path("/proc/sys/vm/mmap_rnd_bits").read_text().strip())
    except (OSError, ValueError):
        return None


def ensure_deps(cache_root):
    """The pinned sources, when the caller gave none (no --deps, no NIMHSM_DEPS): fetched once by `release.py deps` (the one step that needs the
    network and git, before any fuzzing) into --cache (the folder the runner gives: it outlives the run but may be wiped at any time, which only makes the next run
    slower), never into --corpus or HOME. The folder is named by the hash of pins.json, so a changed pin fetches again."""
    pins = ROOT / "tools" / "release" / "pins.json"
    target = cache_root / "deps" / hashlib.sha256(pins.read_bytes()).hexdigest()[:16]
    if (target / ".complete").exists():
        return str(target)
    work = target.with_name(target.name + ".tmp")
    if work.exists():
        shutil.rmtree(work)
    work.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "release" / "release.py"), "deps", str(work)], check=True, cwd=ROOT)
    (work / ".complete").write_text("")
    if target.exists():
        shutil.rmtree(target)
    work.rename(target)
    return str(target)


def libfuzzer(exe, args, timeout=None):
    env = {"ASAN_OPTIONS": "detect_leaks=1", "PATH": os.environ.get("PATH", "")}
    return subprocess.run([str(exe)] + args, capture_output=True, text=True, cwd=ROOT, env=env, timeout=timeout)


def stat(stderr, key):
    """libFuzzer's final statistics are `stat::key: value` lines made to be read by programs."""
    for line in stderr.splitlines():
        if line.startswith("stat::%s:" % key):
            return int(line.split(":")[-1])
    return 0


def count_files(d):
    return sum(1 for f in d.iterdir() if f.is_file())


def fuzz_target(runner, target, seconds, corpus_root, crashes_root, cache_root):
    name = runner.corpus_name(target)
    exe = runner.OUT / target
    corpus = corpus_root / target
    crashes = crashes_root / target
    crashes.mkdir(parents=True, exist_ok=True)
    corpus.mkdir(parents=True, exist_ok=True)
    result = {"target": target, "seconds_requested": seconds, "seconds_measured": 0.0, "execs": 0, "corpus_files": 0,
              "failures": [], "error": ""}
    if count_files(corpus) == 0:
        for f in sorted((ROOT / "fuzz" / "corpus" / name).glob("*")):
            shutil.copy2(f, corpus / f.name)
    prefix = str(crashes) + "/" + target + "-"
    before = {f.name for f in crashes.iterdir()}
    # 1. the replay: the corpus and every saved crash, once each (a mended crash must stay mended)
    replay = libfuzzer(exe, ["-runs=0", "-timeout=10", "-artifact_prefix=" + prefix, str(corpus)] +
                       [str(f) for f in sorted(crashes.iterdir()) if f.is_file() and f.name in before])
    if replay.returncode != 0:
        result["failures"].append("the replay failed (exit %d)" % replay.returncode)
        result["tail"] = "\n".join(replay.stderr.splitlines()[-25:])
    # 2. the fuzzing
    if seconds > 0 and not result["failures"]:
        start = time.time()
        p = libfuzzer(exe, ["-max_total_time=%d" % seconds, "-timeout=10", "-print_final_stats=1", "-artifact_prefix=" + prefix, str(corpus)])
        result["seconds_measured"] = time.time() - start
        result["execs"] = stat(p.stderr, "number_of_executed_units")
        new = sorted(f.name for f in crashes.iterdir() if f.name not in before)
        if p.returncode != 0 or new:
            result["failures"].append("exit %d, new artifacts: %s" % (p.returncode, ", ".join(new) or "none"))
            result["tail"] = "\n".join(p.stderr.splitlines()[-25:])
    # 3. the merge keeps the files that add coverage; the corpus is replaced only when the merge worked
    if not result["failures"]:
        merged = cache_root / "merge" / target       # --corpus holds the corpus only
        if merged.exists():
            shutil.rmtree(merged)
        merged.mkdir(parents=True)
        m = libfuzzer(exe, ["-merge=1", "-timeout=10", str(merged), str(corpus)])
        if m.returncode == 0 and count_files(merged) > 0:
            for old in corpus.iterdir():
                if old.is_file():
                    old.unlink()
            for new in merged.iterdir():
                shutil.move(str(new), str(corpus / new.name))   # another file system is possible: not rename
        else:
            result["error"] = "the merge failed (exit %d); the corpus was kept as it was" % m.returncode
        shutil.rmtree(merged, ignore_errors=True)
    result["corpus_files"] = count_files(corpus)
    return result


def write_junit(results, path, rnd_bits):
    suite = ET.Element("testsuite", name="fuzz", tests=str(len(results)),
                       failures=str(sum(bool(r["failures"]) for r in results)),
                       errors=str(sum(bool(r["error"]) and not r["failures"] for r in results)),
                       time="%.1f" % sum(r["seconds_measured"] for r in results))
    props = ET.SubElement(suite, "properties")
    ET.SubElement(props, "property", name="vm.mmap_rnd_bits", value="unreadable" if rnd_bits is None else str(rnd_bits))
    for r in results:
        case = ET.SubElement(suite, "testcase", classname="fuzz", name=r["target"], time="%.1f" % r["seconds_measured"])
        p = ET.SubElement(case, "properties")
        for k in ("seconds_requested", "seconds_measured", "execs", "corpus_files"):
            v = r[k]
            ET.SubElement(p, "property", name=k, value=("%.1f" % v) if isinstance(v, float) else str(v))
        if r["failures"]:
            ET.SubElement(case, "failure", message="; ".join(r["failures"])).text = r.get("tail", "")
        elif r["error"]:
            ET.SubElement(case, "error", message=r["error"])
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def verdict(results):
    """The problems that fail the run: a failing target, an error, a target that measured less than 90 % of its seconds."""
    bad = []
    for r in results:
        if r["failures"]:
            bad.append("%s: %s" % (r["target"], "; ".join(r["failures"])))
        elif r["error"]:
            bad.append("%s: %s" % (r["target"], r["error"]))
        elif r["seconds_requested"] > 0 and r["seconds_measured"] < MIN_SHARE * r["seconds_requested"]:
            bad.append("%s: measured %.1f s of %d s requested (less than %d %%)" % (
                r["target"], r["seconds_measured"], r["seconds_requested"], MIN_SHARE * 100))
    return bad


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "cflite":
        load_runner().cflite()
        return
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=int, required=True, help="seconds of fuzzing in all, divided among the targets (0: replay only)")
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--crashes", required=True)
    ap.add_argument("--cache", help="a folder for the pinned sources, the compiler caches and the merge (default: build/fuzz/cache)")
    ap.add_argument("--junit", required=True)
    ap.add_argument("--nim", help="the folder of the Nim toolchain (its bin/nim); default: nim on the PATH")
    ap.add_argument("--deps", help="the pinned sources (release.py deps); default: NIMHSM_DEPS, else fetched once into --cache/deps/")
    ap.add_argument("targets", nargs="*", help="a subset of the targets (default: all)")
    a = ap.parse_args()
    if a.seconds < 0:
        sys.exit("fuzz.py: --seconds is negative")
    runner = load_runner()
    names = a.targets or runner.targets()
    unknown = [n for n in names if n not in runner.targets()]
    if unknown or not names:
        sys.exit("fuzz.py: unknown or no target: " + ", ".join(unknown))
    bits = mmap_rnd_bits()
    if bits is not None and bits > 28:
        sys.exit("fuzz.py: vm.mmap_rnd_bits is %d (above 28): an AddressSanitizer binary of an old libasan crashes at start now and then; "
                 "the owner sets it to 28 (sysctl vm.mmap_rnd_bits=28), the script does not" % bits)
    corpus, crashes = pathlib.Path(a.corpus).resolve(), pathlib.Path(a.crashes).resolve()
    corpus.mkdir(parents=True, exist_ok=True)
    crashes.mkdir(parents=True, exist_ok=True)
    runner.OUT.mkdir(parents=True, exist_ok=True)
    cache = pathlib.Path(a.cache).resolve() if a.cache else runner.OUT / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    deps = a.deps or os.environ.get("NIMHSM_DEPS") or ensure_deps(cache)
    runner.build(names, a.nim, deps, str(cache))
    each = a.seconds // len(names)
    results = []
    for t in names:
        r = fuzz_target(runner, t, each, corpus, crashes, cache)
        results.append(r)
        print("%-5s %-10s %9d execs %7.1f of %d s, corpus %d files%s" % (
            "FAIL" if r["failures"] else ("ERR" if r["error"] else "ok"), t, r["execs"], r["seconds_measured"], each,
            r["corpus_files"], "  " + "; ".join(r["failures"] or [r["error"]]) if r["failures"] or r["error"] else ""), flush=True)
    write_junit(results, a.junit, bits)
    ET.parse(a.junit)                      # a missing or unclosed file is a failure
    bad = verdict(results)
    for line in bad:
        print("fuzz.py:", line, file=sys.stderr)
    print("%d targets, %d problems; result in %s" % (len(names), len(bad), a.junit))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
