#!/usr/bin/env python3
"""The metrics of hsmgate and of nimhsm after the same requests: the lines of /metrics must be equal, at both levels of detail
(basic, full), apart from the gauges of the runtime of the process (hsmgate_go_*, hsmgate_process_*), which differ by language.

Needs HSMGATE_BIN, NIMHSM_BIN and HSMGATE_DEV_DIR (made by `hsmgate dev -dir`).
"""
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
work = pathlib.Path(tempfile.mkdtemp(prefix="metricsdiff"))
failures = []

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(dev / "clients/ca.pem"))
ctx.load_cert_chain(str(dev / "clients/demo.pem"), str(dev / "clients/demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
base = (dev / "hsmgate.yaml").read_text()


def get(port, method, path, body=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    c.request(method, path, body)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


class UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(self._path)


def admin(sock, path):
    c = UnixConn(sock)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read().decode()      # http.client decodes a chunked body
    c.close()
    return r.status, body


def run(detail, ports):
    socks, procs = {}, []
    for name, exe in (("go", hsmgate), ("nim", nimhsm)):
        port = ports[name]
        c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
        socks[name] = str(work / ("%s-%s.sock" % (name, detail)))
        c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}\nadmin_socket: %s\nmetrics: {enabled: true, detail: %s}" % (work / ("%s-%s.log" % (name, detail)), socks[name], detail), c)
        cfg = work / ("%s-%s.yaml" % (name, detail))
        cfg.write_text(c)
        procs.append(subprocess.Popen([exe, "serve", "-config", str(cfg)], stderr=open(work / ("%s-%s.err" % (name, detail)), "w")))
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not all(os.path.exists(s) for s in socks.values()):
            time.sleep(0.1)
        time.sleep(0.5)
        out = {}
        for name, port in ports.items():
            enc = '{"plaintext":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}'
            get(port, "PUT", "/v1/transit/encrypt/demo", enc)
            get(port, "PUT", "/v1/transit/encrypt/demo", enc)
            get(port, "PUT", "/v1/transit/decrypt/demo", '{"ciphertext":"vault:v1:AAAA"}')
            get(port, "PUT", "/v1/transit/encrypt/nokey", enc)
            get(port, "PUT", "/v1/transit/encrypt/demo-ctx", enc)
            get(port, "PUT", "/v1/transit/encrypt/demo", "{")
            get(port, "GET", "/v1/transit/keys/demo")
            st, text = admin(socks[name], "/metrics")
            assert st == 200, (name, st, text)
            out[name] = [l for l in text.splitlines() if not l.startswith(("hsmgate_go_", "hsmgate_process_", "# HELP hsmgate_go_", "# HELP hsmgate_process_",
                                                                         "# TYPE hsmgate_go_", "# TYPE hsmgate_process_"))]
        ok = out["go"] == out["nim"]
        print(("ok   " if ok else "DIFF ") + "metrics, detail %s (%d lines)" % (detail, len(out["go"])))
        if not ok:
            failures.append(detail)
            only_go = [l for l in out["go"] if l not in out["nim"]]
            only_nim = [l for l in out["nim"] if l not in out["go"]]
            print("   only hsmgate:", only_go[:8])
            print("   only nim-hsm:", only_nim[:8])
        # the runtime gauges nim-hsm does give
        names = {l.split("{")[0].split(" ")[0] for l in admin(socks["nim"], "/metrics")[1].splitlines() if l and not l.startswith("#")}
        print("     nim-hsm also has:", sorted(n for n in names if n.startswith("hsmgate_process_")))
    finally:
        for p in procs:
            p.send_signal(signal.SIGTERM)
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


run("basic", {"go": 27440, "nim": 27441})
run("full", {"go": 27442, "nim": 27443})
print("work dir:", work)
sys.exit(1 if failures else 0)
