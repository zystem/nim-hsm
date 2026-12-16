#!/usr/bin/env python3
"""Wipe check: after an operation, no copy of a secret is left in the memory of the process.

  python3 tools/wipe/run.py [--nim DIR] [--deps DIR]     build tests/wipe/twipe.nim, run every case, scan the memory
  python3 tools/wipe/run.py selftest                     test the scanner on a known process

For each case the program `twipe needles CASE` prints the secrets (name, hex, how many copies it may hold on purpose); then
`twipe run CASE` does the same work, wipes what the test itself holds and stops itself with SIGSTOP. This script reads every
readable mapping of the stopped process through /proc/PID/mem and counts each secret in it. More copies than allowed is a
failure; it says in which mapping and at which offset. Two cases are controls: `control-leak` keeps a copy and MUST be found,
`control-wiped` wipes its copies and must NOT be found, so a scanner that sees nothing, or a wipe that the compiler removed,
cannot pass. Results: build/results/twipe.xml (JUnit) and build/results/wipe-counts.json.
Needs the permission to read the memory of a child (Linux: always for a child of the same user; no ptrace_scope change needed).
"""
import argparse
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
BUILD = ROOT / "build"
RESULTS = BUILD / "results"
CONTROL_FOUND, CONTROL_CLEAN = "control-leak", "control-wiped"
CHUNK = 1 << 20


def regions(pid):
    """(start, end, name) of the readable mappings, except the ones the kernel does not let be read."""
    out = []
    with open("/proc/%d/maps" % pid) as f:
        for line in f:
            parts = line.split(None, 5)
            addr, perms = parts[0], parts[1]
            name = parts[5].strip() if len(parts) > 5 else "[anon]"
            if "r" not in perms or name in ("[vvar]", "[vsyscall]", "[vvar_vclock]"):
                continue
            a, b = addr.split("-")
            out.append((int(a, 16), int(b, 16), name))
    return out


def scan(pid, needles):
    """{needle name: [(mapping, address), ...]} for the copies of each needle in the memory of the stopped process."""
    found = {n: [] for n in needles}
    longest = max(len(v) for v in needles.values())
    fd = os.open("/proc/%d/mem" % pid, os.O_RDONLY)
    try:
        for start, end, name in regions(pid):
            pos = start
            tail = b""
            while pos < end:
                n = min(CHUNK, end - pos)
                try:
                    data = os.pread(fd, n, pos)
                except OSError:
                    break
                if not data:
                    break
                buf = tail + data
                base = pos - len(tail)
                for nm, needle in needles.items():
                    i = buf.find(needle)
                    while i >= 0:
                        if i + len(needle) > len(tail) or not tail:     # not a copy that the previous chunk already counted
                            found[nm].append((name, base + i))
                        i = buf.find(needle, i + 1)
                tail = buf[-(longest - 1):] if longest > 1 else b""
                pos += len(data)
    finally:
        os.close(fd)
    return found


def stopped_child(argv):
    """Start the program and wait until it stops itself; returns the process."""
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    st = os.waitid(os.P_PID, p.pid, os.WSTOPPED | os.WEXITED | os.WNOWAIT)
    if st.si_code != os.CLD_STOPPED:
        err = p.stderr.read().decode(errors="replace")
        p.wait()
        raise RuntimeError("%s did not stop itself (code %s): %s" % (argv, st.si_code, err[-500:]))
    return p


def read_needles(exe, case):
    needles, allowed = {}, {}
    out = subprocess.run([exe, "needles", case], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        name, hexs, mx = line.split()
        needles[name] = bytes.fromhex(hexs)
        allowed[name] = int(mx)
    return needles, allowed


def selftest():
    """The scanner finds a known value in a stopped process, finds it twice when there are two, and not when there is none."""
    code = ("import os,signal,sys\n"
            "a=bytes.fromhex(sys.argv[1]); b=a if sys.argv[2]=='2' else b''\n"
            "keep=[bytearray(a), bytearray(b)]\n"
            "os.kill(os.getpid(), signal.SIGSTOP)\n")
    needle = bytes(range(7, 39))
    for copies, want in (("2", 2), ("1", 1)):
        p = stopped_child([sys.executable, "-c", code, needle.hex(), copies])
        try:
            got = [h for h in scan(p.pid, {"n": needle})["n"]]
            # the interpreter holds the argument text too (hex, not raw bytes), so only the raw copies are counted
            assert len(got) >= want, (copies, got)
            none = scan(p.pid, {"x": os.urandom(32)})["x"]      # never given to the child
            assert len(none) == 0, none
        finally:
            p.kill()
            p.wait()
    print("selftest: ok")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        return selftest()
    ap = argparse.ArgumentParser()
    ap.add_argument("--nim")
    ap.add_argument("--deps")
    a = ap.parse_args()
    env = dict(os.environ)
    if a.deps:
        env["NIMHSM_DEPS"] = str(pathlib.Path(a.deps).resolve())
    nim = str(pathlib.Path(a.nim).resolve() / "bin" / "nim") if a.nim else "nim"
    exe = str(BUILD / "twipe")
    BUILD.mkdir(exist_ok=True)
    # -d:release as the program is built
    subprocess.run([nim, "c", "--hints:off", "--warnings:off", "-d:release", "--nimcache:" + str(BUILD / "cache-twipe"),
                    "-o:" + exe, str(ROOT / "tests/wipe/twipe.nim")], cwd=ROOT, env=env, check=True)
    cases = subprocess.run([exe, "list"], capture_output=True, text=True, check=True).stdout.split()
    results, counts = {}, {}
    work = tempfile.TemporaryDirectory()
    os.environ["TWIPE_DIR"] = work.name          # the folder of the key file of a case (made by the `needles` run)
    for case in cases:
        needles, allowed = read_needles(exe, case)
        p = stopped_child([exe, "run", case])
        try:
            found = scan(p.pid, needles)
        finally:
            p.kill()
            p.wait()
        counts[case] = {n: len(h) for n, h in found.items()}
        bad = []
        for n, hits in found.items():
            if case == CONTROL_FOUND:
                if not hits:
                    bad.append("the control was not found: the scanner sees nothing")
            elif len(hits) > allowed[n]:
                bad.append("%s: %d copies, %d allowed: %s" % (n, len(hits), allowed[n],
                           ", ".join("%s+0x%x" % (m, ad) for m, ad in hits[:6])))
        results[case] = bad
        print("%-18s %s" % (case, counts[case]), "FAILED" if bad else "ok", flush=True)
    suite = ET.Element("testsuite", name="wipe", tests=str(len(cases)), failures=str(sum(1 for b in results.values() if b)))
    for case in cases:
        tc = ET.SubElement(suite, "testcase", classname="wipe", name=case)
        ET.SubElement(tc, "system-out").text = json.dumps(counts[case])
        if results[case]:
            ET.SubElement(tc, "failure", message="; ".join(results[case])[:1000])
    RESULTS.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(RESULTS / "twipe.xml", encoding="utf-8", xml_declaration=True)
    (RESULTS / "wipe-counts.json").write_text(json.dumps(counts, indent=1))
    root = ET.parse(RESULTS / "twipe.xml").getroot()
    failed = [c.get("name") for c in root.iter("testcase") if c.find("failure") is not None]
    print("%d cases; failed: %s" % (len(cases), failed or "none"))
    for case, bad in results.items():
        for b in bad:
            print("  %s: %s" % (case, b))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
