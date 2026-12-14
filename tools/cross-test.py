#!/usr/bin/env python3
"""Interop of nim-hsm with the real hsmgate, both ways, with hsmgate's own client.

Needs: a built hsmgate (HSMGATE_BIN), a built nimhsm (NIMHSM_BIN), and a directory made by
`hsmgate dev -dir DIR` (HSMGATE_DEV_DIR). The same soft key, certificates and policy serve both
programs: nim-hsm on 8443 (the dev file as it is), hsmgate on 8444 (a copy with its own audit file).
It prints one line per step and exits 1 if a step did not do what hsmgate does.
"""
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(os.environ.get("NIMHSM_WORK", dev))

cfg_nim = dev / "hsmgate.yaml"
text = cfg_nim.read_text()
cfg_go = work / "go.yaml"
cfg_go.write_text(re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}" % (work / "audit-go.log"),
                         text.replace("127.0.0.1:8443", "127.0.0.1:8444")))
audit_nim = pathlib.Path(re.search(r"audit: \{file: ([^}]*)\}", text).group(1).strip())
audit_nim.write_text("")

base = dict(os.environ, HSMGATE_CA=str(dev / "clients/ca.pem"), HSMGATE_CERT=str(dev / "clients/demo.pem"),
            HSMGATE_KEYFILE=str(dev / "clients/demo.key"), HSMGATE_TRANSIT_KEY="demo")
NIM, GO = "https://127.0.0.1:8443", "https://127.0.0.1:8444"
failures = []


def client(addr, args, data):
    env = dict(base, HSMGATE_ADDR=addr)
    r = subprocess.run([hsmgate] + args, input=data, capture_output=True, env=env, timeout=20)
    return r.returncode, r.stdout, r.stderr.decode().strip()


def step(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (": " + detail if detail and not ok else ""))
    if not ok:
        failures.append(name)


servers = [subprocess.Popen([nimhsm, "serve", "-config", str(cfg_nim)], stderr=open(work / "nim.err", "w")),
           subprocess.Popen([hsmgate, "serve", "-config", str(cfg_go)], stderr=open(work / "go.err", "w"))]
try:
    time.sleep(1.5)
    rc, sealed_nim, err = client(NIM, ["encrypt"], b"made by the go client at nim\n")
    step("go client encrypts at nim-hsm", rc == 0, err)
    rc, out, err = client(GO, ["decrypt"], sealed_nim)
    step("hsmgate opens what nim-hsm sealed", rc == 0 and out == b"made by the go client at nim", err)
    rc, sealed_go, err = client(GO, ["encrypt"], b"made at go\n")
    step("go client encrypts at hsmgate", rc == 0, err)
    rc, out, err = client(NIM, ["decrypt"], sealed_go)
    step("nim-hsm opens what hsmgate sealed", rc == 0 and out == b"made at go", err)
    rc, c, err = client(NIM, ["encrypt", "-transit-key", "demo-ctx", "-context", "demo/a"], b"x\n")
    step("a context key seals at nim-hsm", rc == 0, err)
    rc, out, err = client(GO, ["decrypt", "-transit-key", "demo-ctx", "-context", "demo/a"], c)
    step("hsmgate opens it with the same context", rc == 0 and out == b"x", err)
    rc, out, err = client(NIM, ["decrypt", "-transit-key", "demo-ctx", "-context", "demo/b"], c)
    step("nim-hsm refuses another context", rc != 0 and "cannot be opened" in err, err)
    rc, out, err = client(NIM, ["decrypt", "-transit-key", "demo-ctx", "-context", "other/x"], c)
    step("nim-hsm refuses a context outside allow", rc != 0, err)
finally:
    for p in servers:
        p.send_signal(signal.SIGTERM)
    for p in servers:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
sys.exit(1 if failures else 0)
