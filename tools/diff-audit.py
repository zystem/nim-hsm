#!/usr/bin/env python3
"""The audit of hsmgate and of nimhsm under the same conditions:
 1. rotation by size (audit.max_size_mb 1, max_files 2): after the same calls the files are audit.log, .1, .2 and no .3, no
    file is larger than the limit by more than a line, every line is whole JSON;
 2. a reader of standard output that stopped reading (audit.write_timeout_seconds 2): the calls are answered until the pipe
    is full, then one call is refused with 503 `audit log unavailable` after about the limit, the next ones at once, and when
    the reader goes on the service answers again and says on standard error that a line was written late;
 3. the mode of a file the service creates (0640 under a umask of 077), the file kept on SIGHUP after logrotate renamed it.
Needs HSMGATE_BIN, NIMHSM_BIN and HSMGATE_DEV_DIR (made by `hsmgate dev -dir`).
"""
import http.client
import json
import os
import pathlib
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(tempfile.mkdtemp(prefix="auditdiff"))
base = (dev / "hsmgate.yaml").read_text()
failures = []
PT = '{"plaintext":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}'

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(dev / "clients/ca.pem"))
ctx.load_cert_chain(str(dev / "clients/demo.pem"), str(dev / "clients/demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3


def check(label, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else ": %s" % (detail,)))
    if not cond:
        failures.append(label)


def config(name, port, audit_block):
    c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
    c = re.sub(r"audit: \{file: [^}]*\}", audit_block, c)
    p = work / (name + ".yaml")
    p.write_text(c)
    return p


def wait_port(port, secs=15):
    import socket
    end = time.time() + secs
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("no listener on %d" % port)


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()


def call(c, body=PT, path="/v1/transit/encrypt/demo"):
    c.request("PUT", path, body)
    r = c.getresponse()
    r.read()
    return r.status


# 1 and 3: the file
for name, exe, port in (("go", hsmgate, 29440), ("nim", nimhsm, 29441)):
    audit = work / (name + "-rot.log")
    cfg = config(name + "-rot", port, "audit: {file: %s, max_size_mb: 1, max_files: 2}" % audit)
    proc = subprocess.Popen([exe, "serve", "-config", str(cfg)], stderr=open(work / (name + "-rot.err"), "w"), preexec_fn=lambda: os.umask(0o077))
    try:
        wait_port(port)
        c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
        n = 0
        t0 = time.time()
        while not (audit.with_name(audit.name + ".2").exists()) and n < 40000:
            assert call(c) == 200
            n += 1
        check("[%s] after %d calls the file was rotated twice" % (name, n), audit.with_name(audit.name + ".2").exists())
        for _ in range(50):
            call(c)
        files = sorted(p.name for p in work.glob(name + "-rot.log*"))
        check("[%s] the files are audit.log, .1, .2 and no .3" % name, files == [name + "-rot.log", name + "-rot.log.1", name + "-rot.log.2"], files)
        big = max(p.stat().st_size for p in work.glob(name + "-rot.log*"))
        check("[%s] no file is more than a line over the limit (%d bytes)" % (name, big), big <= (1 << 20) + 400)
        bad = 0
        for p in work.glob(name + "-rot.log*"):
            for line in p.read_text().splitlines():
                try:
                    json.loads(line)
                except ValueError:
                    bad += 1
        check("[%s] every line is whole JSON" % name, bad == 0, bad)
        mode = oct(audit.stat().st_mode & 0o777)
        check("[%s] the file the service made has mode 0640 under a umask of 077" % name, mode == "0o640", mode)
        # SIGHUP after logrotate renamed the file
        audit.rename(work / (name + "-rot.renamed"))
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        call(c)
        check("[%s] after SIGHUP the lines go to a new file at the old name" % name, audit.exists() and len(audit.read_text().splitlines()) == 1)
    finally:
        stop(proc)

# 2: a reader of standard output that stopped reading
res = {}
for name, exe, port in (("go", hsmgate, 29442), ("nim", nimhsm, 29443)):
    cfg = config(name + "-pipe", port, "audit: {write_timeout_seconds: 2}")
    r_fd, w_fd = os.pipe()
    err = open(work / (name + "-pipe.err"), "w")
    proc = subprocess.Popen([exe, "serve", "-config", str(cfg)], stdout=w_fd, stderr=err)
    os.close(w_fd)
    try:
        wait_port(port)
        c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
        answered = 0
        first_503 = None
        took = None
        while answered < 5000:
            t0 = time.time()
            st = call(c)
            if st != 200:
                took = time.time() - t0
                first_503 = st
                break
            answered += 1
        check("[%s] the calls are answered until the pipe is full (%d), then one is refused with 503" % (name, answered), first_503 == 503 and answered > 50, (first_503, answered))
        check("[%s] that call took about the limit of 2 s (%.2f s)" % (name, took or -1), took is not None and 1.5 < took < 4, took)
        t0 = time.time()
        st = call(c)
        check("[%s] the next call is refused at once (%.2f s)" % (name, time.time() - t0), st == 503 and time.time() - t0 < 0.5)
        # the reader goes on
        os.set_blocking(r_fd, False)
        end = time.time() + 5
        while time.time() < end:
            try:
                if not os.read(r_fd, 1 << 20):
                    break
            except BlockingIOError:
                break
        time.sleep(0.5)
        st = call(c)
        ok_again = False
        for _ in range(20):
            st = call(c)
            if st == 200:
                ok_again = True
                break
            time.sleep(0.2)
            try:
                os.read(r_fd, 1 << 20)
            except BlockingIOError:
                pass
        check("[%s] when the reader goes on the service answers again" % name, ok_again, st)
        text = (work / (name + "-pipe.err")).read_text()
        check("[%s] standard error says that a line was written late" % name, "written late" in text, text[-300:])
    finally:
        stop(proc)
        os.close(r_fd)
print("work dir:", work)
print("%d failures" % len(failures))
sys.exit(1 if failures else 0)
