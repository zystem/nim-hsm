#!/usr/bin/env python3
"""The card path end to end, with a PKCS#11 module in software (tests/fakep11) and, beside nimhsm, hsmgate on
the same scenario: locked at start, encrypt without a PIN, a refused decrypt, a wrong PIN, the right PIN, an
unlock of an unlocked token, the card taken out and put back, a pin_file at start. The answers of the two
programs must be equal.

Needs HSMGATE_BIN (built with cgo), NIMHSM_BIN, HSMGATE_DEV_DIR (made by `hsmgate dev -dir`) and FAKEP11_LIB
(the built tests/fakep11/fakep11.nim: nim c --app:lib --mm:arc). NOT a test with a real card or SoftHSM2.
"""
import base64
import http.client
import json
import os
import pathlib
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
module = os.environ["FAKEP11_LIB"]
work = pathlib.Path(tempfile.mkdtemp(prefix="p11e2e"))
failures = []

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(dev / "clients/ca.pem"))
ctx.load_cert_chain(str(dev / "clients/demo.pem"), str(dev / "clients/demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3


class Prog:
    def __init__(self, name, exe, port, pin_file=False):
        self.name, self.exe, self.port = name, exe, port
        self.state = work / (name + "-state")
        self.state.mkdir()
        (self.state / "key.hex").write_text((dev / "soft-key.hex").read_text())
        (self.state / "pin").write_text("123456")
        (self.state / "serial").write_text("S1")
        (self.state / "present").write_text("")
        self.admin = str(work / (name + ".sock"))
        self.audit = work / (name + "-audit.log")
        self.cfg = work / (name + ".yaml")
        pin_line = ""
        if pin_file:
            pf = work / (name + ".pin")
            pf.write_text("123456\n")
            pf.chmod(0o400)
            pin_line = ", pin_file: %s" % pf
        base = (dev / "hsmgate.yaml").read_text()
        c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
        c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}\nadmin_socket: %s" % (self.audit, self.admin), c)
        c = re.sub(r"tokens:\n  - name: soft\n    type: soft\n    keys: \{m1: [^}]*\}",
                   "tokens:\n  - {name: soft, type: soft, keys: {m1: %s}}\n  - {name: card, type: pkcs11, module: %s, token_serial: S1, keys: {m1: \"01\"}%s}" % (dev / "soft-key.hex", module, pin_line), c)
        # the key "demo" now lives on the card (the same key as the soft one, so the two programs and the Go client agree)
        c = c.replace("  demo:\n    versions: [{token: soft, label: m1}]", "  demo:\n    versions: [{token: card, label: m1}]")
        self.cfg.write_text(c)
        self.proc = None
        self.env = dict(os.environ, FAKEP11_STATE=str(self.state))

    def start(self):
        self.proc = subprocess.Popen([self.exe, "serve", "-config", str(self.cfg)], env=self.env, stderr=open(work / (self.name + ".err"), "w"))
        deadline = time.time() + 15
        while time.time() < deadline:
            if os.path.exists(self.admin):
                try:
                    socket.create_connection(("127.0.0.1", self.port), 0.3).close()
                    return
                except OSError:
                    pass
            time.sleep(0.1)
        raise RuntimeError(self.name + " did not start: " + (work / (self.name + ".err")).read_text())

    def stop(self):
        if self.proc:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def transit(self, op, payload):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=10)
        c.request("PUT", "/v1/transit/%s/demo" % op, json.dumps(payload), {"Content-Type": "application/json"})
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, json.loads(body)

    def admin_call(self, method, path, payload=None):
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.admin)
        s.settimeout(10)
        body = json.dumps(payload).encode() if payload is not None else b""
        s.sendall(("%s %s HTTP/1.1\r\nHost: admin\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, len(body))).encode() + body)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        head, _, text = data.partition(b"\r\n\r\n")
        return int(head.split()[1]), text.decode().strip()

    def audit_lines(self):
        out = []
        for line in self.audit.read_text().splitlines():
            if line.strip():
                j = json.loads(line)
                out.append((j.get("face"), j.get("op"), j.get("result"), j.get("client")))
        return out


def same(label, a, b):
    ok = a == b
    print(("ok   " if ok else "DIFF ") + label + ("" if ok else "\n   go : %r\n   nim: %r" % (a, b)))
    if not ok:
        failures.append(label)


def check(label, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else ": " + str(detail)))
    if not cond:
        failures.append(label)


pt = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
progs = {"go": Prog("go", hsmgate, 25443), "nim": Prog("nim", nimhsm, 25444)}
try:
    for p in progs.values():
        p.start()
    res = {n: [] for n in progs}

    def both(label, fn):
        a, b = fn(progs["go"]), fn(progs["nim"])
        same(label, a, b)
        return a, b

    both("status at start (locked)", lambda p: p.admin_call("GET", "/status"))
    a, _ = both("encrypt works while the card is locked", lambda p: (lambda r: (r[0], r[1]["data"]["key_version"]))(p.transit("encrypt", {"plaintext": pt})))
    cts = {n: p.transit("encrypt", {"plaintext": pt})[1]["data"]["ciphertext"] for n, p in progs.items()}
    both("decrypt while locked is refused", lambda p: p.transit("decrypt", {"ciphertext": cts[p.name]}))
    both("unlock a soft token (not lockable)", lambda p: p.admin_call("POST", "/unlock", {"token": "soft", "pin": "x"}))
    both("unlock an unknown token", lambda p: p.admin_call("POST", "/unlock", {"token": "nope", "pin": "x"}))
    both("a wrong PIN is refused", lambda p: p.admin_call("POST", "/unlock", {"token": "card", "pin": "000000"}))
    both("still locked after the wrong PIN", lambda p: p.admin_call("GET", "/status"))
    both("decrypt after a refused PIN is refused", lambda p: p.transit("decrypt", {"ciphertext": cts[p.name]}))
    both("the right PIN", lambda p: p.admin_call("POST", "/unlock", {"token": "card", "pin": "123456"}))
    both("status ready", lambda p: p.admin_call("GET", "/status"))
    both("unlock of an unlocked token", lambda p: p.admin_call("POST", "/unlock", {"token": "card", "pin": "123456"}))
    both("decrypt works", lambda p: (lambda r: (r[0], r[1]["data"]["plaintext"]))(p.transit("decrypt", {"ciphertext": cts[p.name]})))
    # a text made by one opens at the other: the same key on the card
    st, j = progs["nim"].transit("decrypt", {"ciphertext": cts["go"]})
    check("nim opens what hsmgate sealed (key on the card)", st == 200 and j["data"]["plaintext"] == pt, (st, j))
    # the card out and back
    for p in progs.values():
        (p.state / "present").unlink()
    both("the card taken out: decrypt is unavailable", lambda p: p.transit("decrypt", {"ciphertext": cts[p.name]}))
    both("the card taken out: status", lambda p: p.admin_call("GET", "/status"))
    for p in progs.values():
        (p.state / "present").write_text("")
    both("the card back: decrypt works again with the PIN that was kept", lambda p: (lambda r: (r[0], r[1]["data"]["plaintext"]))(p.transit("decrypt", {"ciphertext": cts[p.name]})))
    # the audit lines of the admin face are the same
    same("audit of the unlocks", [l for l in progs["go"].audit_lines() if l[0] == "admin"], [l for l in progs["nim"].audit_lines() if l[0] == "admin"])
    # the dev-mode listing: `check` says locked and sends no PIN
    out = {}
    for n, p in progs.items():
        (p.state / "present").write_text("")
        chk = subprocess.run([p.exe, "check", "-config", str(p.cfg)], env=p.env, capture_output=True, text=True, timeout=30)
        out[n] = (chk.returncode, [l for l in chk.stdout.splitlines() if l.startswith("key demo ")], chk.stdout.splitlines()[-1] if chk.stdout else "")
    same("check lists the key as locked and sends no PIN", out["go"], out["nim"])
    check("check spent no try of the PIN", all((p.state / "tries").read_text().strip() == "0" for p in progs.values() if (p.state / "tries").exists()))
finally:
    for p in progs.values():
        p.stop()

# a pin_file: ready at start, no unlock needed
pf = {"go": Prog("gopf", hsmgate, 25445, pin_file=True), "nim": Prog("nimpf", nimhsm, 25446, pin_file=True)}
try:
    for p in pf.values():
        p.start()
    time.sleep(0.5)
    a, b = (pf[n].admin_call("GET", "/status") for n in ("go", "nim"))
    same("pin_file: the card is ready at start", a, b)
    check("pin_file: ready", '"card":"ready"' in b[1], b)
    st, j = pf["nim"].transit("decrypt", {"ciphertext": pf["nim"].transit("encrypt", {"plaintext": pt})[1]["data"]["ciphertext"]})
    check("pin_file: decrypt works", st == 200 and j["data"]["plaintext"] == pt, (st, j))
finally:
    for p in pf.values():
        p.stop()
print("work dir:", work)
sys.exit(1 if failures else 0)
