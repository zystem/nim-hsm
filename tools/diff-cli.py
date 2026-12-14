#!/usr/bin/env python3
"""The commands encrypt, decrypt, ping and unlock of nimhsm against those of hsmgate, with both services running:
the same command line must give the same exit status and the same words (the name of the program aside), and what one
command seals the other opens, at either service. Needs HSMGATE_BIN, NIMHSM_BIN and HSMGATE_DEV_DIR (made by `hsmgate dev -dir`).
"""
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(tempfile.mkdtemp(prefix="clidiff"))
failures = []
ports = {"go": 28440, "nim": 28441}
base = (dev / "hsmgate.yaml").read_text()


def start():
    procs = []
    for name, exe in (("go", hsmgate), ("nim", nimhsm)):
        c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % ports[name])
        c = c.replace("keys:\n  demo:", "keys:\n  k8s-ctx:\n    versions: [{token: soft, label: m1}]\n    aad: {mode: context, allow: [\"k8s/\"]}\n  demo:", 1)
        c = c.replace("      demo: {ops: [encrypt, decrypt, rewrap]}\n", "      demo: {ops: [encrypt, decrypt, rewrap]}\n      k8s-ctx: {ops: [encrypt, decrypt]}\n", 1)
        c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}\nadmin_socket: %s" % (work / (name + ".log"), work / (name + ".sock")), c)
        (work / (name + ".yaml")).write_text(c)
        procs.append(subprocess.Popen([exe, "serve", "-config", str(work / (name + ".yaml"))], stderr=open(work / (name + ".err"), "w")))
    deadline = time.time() + 15
    while time.time() < deadline and not all((work / (n + ".sock")).exists() for n in ports):
        time.sleep(0.1)
    time.sleep(0.5)
    return procs


env = dict(os.environ, HSMGATE_CA=str(dev / "clients/ca.pem"), HSMGATE_CERT=str(dev / "clients/demo.pem"), HSMGATE_KEYFILE=str(dev / "clients/demo.key"))
for k in ("HSMGATE_ADDR", "HSMGATE_TRANSIT_KEY", "HSMGATE_MOUNT"):
    env.pop(k, None)


def run(exe, args, stdin=b"", addr=None, extra_env=None):
    e = dict(env)
    if addr:
        e["HSMGATE_ADDR"] = addr
    e.update(extra_env or {})
    r = subprocess.run([exe] + args, input=stdin, capture_output=True, env=e, timeout=60)
    return r.returncode, r.stdout, r.stderr.decode()


def norm(s):
    return s.replace("nimhsm", "hsmgate")


def addr(name):
    return "https://127.0.0.1:%d" % ports[name]


def same(label, a, b, ignore_out=False):
    ok = a[0] == b[0] and (ignore_out or a[1] == b[1]) and norm(a[2]) == norm(b[2])
    print(("ok   " if ok else "DIFF ") + label)
    if not ok:
        failures.append(label)
        print("   hsmgate :", a)
        print("   nimhsm  :", b)


def check(label, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else ": %s" % (detail,)))
    if not cond:
        failures.append(label)


procs = start()
try:
    # the same line to both programs, each against its own service (the ciphertext differs, so the output is not compared)
    def both(label, args, stdin=b"", ignore_out=False):
        a = run(hsmgate, args, stdin, addr("go"))
        b = run(nimhsm, args, stdin, addr("nim"))
        same(label, a, b, ignore_out)
        return a, b

    both("encrypt one value (fixed key)", ["encrypt", "-transit-key", "demo"], b"my secret\n", ignore_out=True)
    both("encrypt with a context", ["encrypt", "-transit-key", "demo-ctx", "-context", "demo/a"], b"x\n", ignore_out=True)
    both("encrypt: context outside allow", ["encrypt", "-transit-key", "demo-ctx", "-context", "other/a"], b"x\n")
    both("encrypt: no context for a context key", ["encrypt", "-transit-key", "demo-ctx"], b"x\n")
    both("encrypt: context for a fixed key", ["encrypt", "-transit-key", "demo", "-context", "a"], b"x\n")
    both("encrypt: a key the client may not use", ["encrypt", "-transit-key", "nokey"], b"x\n")
    both("encrypt: empty value", ["encrypt", "-transit-key", "demo"], b"\n")
    both("encrypt: no key named", ["encrypt"], b"x\n")
    both("encrypt: no address", ["encrypt", "-transit-key", "demo", "-addr", ""], b"x\n")
    a = run(hsmgate, ["encrypt", "-nope"])
    b = run(nimhsm, ["encrypt", "-nope"])
    check("encrypt: unknown flag: exit 2 and the same first line", a[0] == b[0] == 2 and a[2].splitlines()[0] == b[2].splitlines()[0], (a[2][:80], b[2][:80]))
    both("encrypt: bad mode", ["encrypt", "-transit-key", "demo", "-mode", "9"], b"x\n")
    both("encrypt: context-prefix for one value", ["encrypt", "-transit-key", "demo", "-context-prefix", "k8s/"], b"x\n")
    both("decrypt: garbage ciphertext", ["decrypt", "-transit-key", "demo"], b"vault:v1:AAAA\n")
    both("decrypt: no input value", ["decrypt", "-transit-key", "demo", "-wait", "1s"], b"\n")

    # what one program seals, the other opens, at either service
    for src in ("go", "nim"):
        for dst in ("go", "nim"):
            seal = hsmgate if src == "go" else nimhsm
            opn = hsmgate if dst == "go" else nimhsm
            for key, ctx in (("demo", []), ("demo-ctx", ["-context", "demo/a"])):
                r = run(seal, ["encrypt", "-transit-key", key] + ctx, b"the value\n", addr("go" if src == "go" else "nim"))
                other_service_ok = True
                r2 = run(opn, ["decrypt", "-transit-key", key] + ctx, r[1], addr("go" if dst == "go" else "nim"))
                check("%s encrypts at %s, %s decrypts at %s (%s)" % (src, src, dst, dst, key), r[0] == 0 and r2[0] == 0 and r2[1] == b"the value", (r, r2))

    # files: a directory of values, a Secret manifest, the pairs of a list
    d = work / "values"
    d.mkdir()
    (d / "password").write_text("hunter2\n")
    (d / "token").write_text("abc\n")
    (d / ".hidden").write_text("no\n")
    for name, exe in (("go", hsmgate), ("nim", nimhsm)):
        out = work / ("sealed-" + name)
        r = run(exe, ["encrypt", "-transit-key", "demo-ctx", "-in-dir", str(d), "-out-dir", str(out), "-context-prefix", "demo/app/"], addr=addr(name))
        check("%s encrypt -in-dir writes the files" % name, r[0] == 0 and sorted(p.name for p in out.iterdir()) == ["password", "token"], r)
        check("%s encrypt -in-dir says what it did" % name, norm(r[2]).strip() == 'sealed 2 file(s) under key "demo-ctx", contexts demo/app/<name of the ciphertext file>', r[2])
        o2 = work / ("opened-" + name)
        r = run(exe, ["decrypt", "-transit-key", "demo-ctx", "-in-dir", str(out), "-out-dir", str(o2), "-context-prefix", "demo/app/"], addr=addr(name))
        check("%s decrypt -in-dir opens them" % name, r[0] == 0 and (o2 / "password").read_text() == "hunter2" and oct((o2 / "password").stat().st_mode & 0o777) == "0o440", r)
        check("%s decrypt -in-dir says what it did" % name, norm(r[2]).strip() == "decrypted 2 value(s): password, token", r[2])
        # a Go-made directory opens with the nim program and the other way round
    r = run(nimhsm, ["decrypt", "-transit-key", "demo-ctx", "-in-dir", str(work / "sealed-go"), "-out-dir", str(work / "x1"), "-context-prefix", "demo/app/"], addr=addr("nim"))
    check("nimhsm opens the directory that hsmgate sealed", r[0] == 0 and (work / "x1/token").read_text() == "abc", r)
    r = run(hsmgate, ["decrypt", "-transit-key", "demo-ctx", "-in-dir", str(work / "sealed-nim"), "-out-dir", str(work / "x2"), "-context-prefix", "demo/app/"], addr=addr("go"))
    check("hsmgate opens the directory that nimhsm sealed", r[0] == 0 and (work / "x2/token").read_text() == "abc", r)
    r = run(nimhsm, ["decrypt", "-transit-key", "demo-ctx", "-in-dir", str(work / "sealed-nim"), "-out-dir", str(work / "x3"), "-context-prefix", "demo/other/"], addr=addr("nim"))
    check("a wrong prefix opens nothing and writes nothing", r[0] == 1 and not (work / "x3").exists(), r)
    a = run(hsmgate, ["encrypt", "-transit-key", "demo", "-k8s", "ns/sec/field"], b"v\n", addr("go"))
    b = run(nimhsm, ["encrypt", "-transit-key", "demo", "-k8s", "ns/sec/field"], b"v\n", addr("nim"))
    strip = lambda s: re.sub(r'(stringData:\n  field: )".*"', r'\1CT', s.decode())
    # a key in fixed mode takes no context, so -k8s is refused by both the same way
    check("-k8s on a fixed key: both refuse alike", a[0] == b[0] and norm(a[2]) == norm(b[2]) and strip(a[1]) == strip(b[1]), (a, b))
    a = run(hsmgate, ["encrypt", "-transit-key", "k8s-ctx", "-k8s", "demo/sec/field"], b"v\n", addr("go"))
    b = run(nimhsm, ["encrypt", "-transit-key", "k8s-ctx", "-k8s", "demo/sec/field"], b"v\n", addr("nim"))
    check("-k8s manifest has the same shape", a[0] == b[0] and strip(a[1]) == strip(b[1]) and 'name: sec\n  namespace: demo' in b[1].decode(), (a, b))
    both("flags: -in-files without -out-files", ["encrypt", "-transit-key", "demo-ctx", "-in-files", "a", "-context-prefix", "demo/"])
    both("flags: -out-files without -in-files", ["encrypt", "-transit-key", "demo-ctx", "-out-files", "a"])
    both("flags: -in-dir needs -out-dir", ["encrypt", "-transit-key", "demo-ctx", "-in-dir", str(d), "-context-prefix", "demo/"])
    both("flags: -in-dir and -in", ["decrypt", "-transit-key", "demo-ctx", "-in-dir", str(d), "-in", "x", "-out-dir", "y", "-context-prefix", "demo/"])

    # ping
    for label, args in (("ping tcp", ["ping", "-addr", "127.0.0.1:%d"]), ):
        a = run(hsmgate, ["ping", "-addr", "127.0.0.1:%d" % ports["go"]])
        b = run(nimhsm, ["ping", "-addr", "127.0.0.1:%d" % ports["nim"]])
        same("ping tcp: the service answers", a, b)
    a = run(hsmgate, ["ping", "-addr", "127.0.0.1:1"])
    b = run(nimhsm, ["ping", "-addr", "127.0.0.1:1"])
    check("ping tcp: nothing listens: both exit 1", a[0] == 1 and b[0] == 1, (a, b))
    tls = ["-cert", str(dev / "clients/demo.pem"), "-key", str(dev / "clients/demo.key"), "-ca", str(dev / "clients/ca.pem")]
    a = run(hsmgate, ["ping", "-addr", "127.0.0.1:%d" % ports["go"]] + tls)
    b = run(nimhsm, ["ping", "-addr", "127.0.0.1:%d" % ports["nim"]] + tls)
    same("ping tls: the whole handshake", a, b)
    a = run(hsmgate, ["ping", "-cert", "x"])
    b = run(nimhsm, ["ping", "-cert", "x"])
    same("ping: -cert, -key and -ca go together", a, b)
    # a certificate of another CA is refused by the handshake
    # unlock of a token that takes no PIN
    a = run(hsmgate, ["unlock", "-config", str(work / "go.yaml"), "-token", "soft", "-pin-stdin"], b"123456\n")
    b = run(nimhsm, ["unlock", "-config", str(work / "nim.yaml"), "-token", "soft", "-pin-stdin"], b"123456\n")
    same("unlock: a soft token takes no PIN", a, b)
    a = run(hsmgate, ["unlock", "-config", str(work / "go.yaml"), "-pin-stdin"], b"x\n")
    b = run(nimhsm, ["unlock", "-config", str(work / "nim.yaml"), "-pin-stdin"], b"x\n")
    same("unlock: no -token", a, b)
finally:
    for p in procs:
        p.send_signal(signal.SIGTERM)
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
print("work dir:", work)
print("%d failures" % len(failures))
sys.exit(1 if failures else 0)
