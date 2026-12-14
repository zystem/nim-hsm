#!/usr/bin/env python3
"""A test of nimhsm on a real card, run ON the host that has the card (stdlib only).

It starts `nimhsm serve` as a given user on a loopback port of its own, with a throw-away CA and client
certificate (from a directory made by `hsmgate dev` elsewhere), a token of type pkcs11 with the PIN FILE of the
service already on the host (the program reads it; this script never does), and one key on the card. It does an
encrypt (public key only), a decrypt (a login and an ECDH on the card) and reads the audit and the admin status.
Nothing is written to the card, no key is made, the service of the host is not touched; the card is opened by a
second process for the length of the test, which hsmgate's own documentation did before.

usage: real-card.py NIMHSM DIR USER MODULE SERIAL KEY_ID PIN_FILE PORT
DIR holds ca.pem, server.pem, server.key, demo.pem, demo.key (copies of the throw-away set).
"""
import base64
import http.client
import json
import os
import pathlib
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time

nimhsm, d, user, module, serial, key_id, pin_file, port = sys.argv[1:9]
port = int(port)
d = pathlib.Path(d)
shutil.chown(d, user, user)
for n in ("ca.pem", "server.pem", "server.key", "demo.pem", "demo.key"):
    shutil.chown(d / n, user, user)
    os.chmod(d / n, 0o400 if n.endswith(".key") else 0o444)
audit = d / "audit.log"
admin = d / "admin.sock"
cfg = d / "real.yaml"
cfg.write_text("""listen: 127.0.0.1:%d
tls: {cert: %s, key: %s, client_ca: %s}
audit: {file: %s}
admin_socket: %s
tokens:
  - {name: card, type: pkcs11, module: %s, token_serial: "%s", pin_file: %s, keys: {c1: "%s"}}
keys:
  probe: {versions: [{token: card, label: c1}], aad: {mode: context, allow: ["probe/"]}}
clients:
  - name: demo
    identity: {cn: demo}
    keys: {probe: {ops: [encrypt, decrypt]}}
""" % (port, d / "server.pem", d / "server.key", d / "ca.pem", audit, admin, module, serial, pin_file, key_id))
os.chmod(cfg, 0o644)
shutil.chown(cfg, user, user)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(d / "ca.pem"))
ctx.load_cert_chain(str(d / "demo.pem"), str(d / "demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3


def uid_gid():
    import pwd
    p = pwd.getpwnam(user)
    return p.pw_uid, p.pw_gid


def demote():
    uid, gid = uid_gid()
    os.setgid(gid)
    os.setuid(uid)


err = open(d / "nimhsm.err", "w")
proc = subprocess.Popen([nimhsm, "serve", "-config", str(cfg)], stderr=err, preexec_fn=demote, cwd=str(d))
failed = []


def check(label, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else ": " + str(detail)))
    if not cond:
        failed.append(label)


def transit(op, payload):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=20)
    c.request("PUT", "/v1/transit/%s/probe" % op, json.dumps(payload))
    r = c.getresponse()
    body = json.loads(r.read())
    c.close()
    return r.status, body


def admin_status():
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(admin))
    s.sendall(b"GET /status HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.partition(b"\r\n\r\n")[2].decode().strip()


try:
    deadline = time.time() + 20
    while time.time() < deadline and not (admin.exists() and socket.socket().connect_ex(("127.0.0.1", port)) == 0):
        time.sleep(0.2)
    time.sleep(2)  # the pin_file is tried at start
    print("stderr of the program:", (d / "nimhsm.err").read_text().strip())
    st = admin_status()
    check("the card is ready after its pin_file was tried once", '"card":"ready"' in st, st)
    plain = b"a data key made for the test, 32 by"
    ctx_b64 = base64.b64encode(b"probe/real-card").decode()
    s1, j = transit("encrypt", {"plaintext": base64.b64encode(plain).decode(), "context": ctx_b64})
    check("encrypt (public key from the card)", s1 == 200, (s1, j))
    if s1 == 200:
        s2, k = transit("decrypt", {"ciphertext": j["data"]["ciphertext"], "context": ctx_b64})
        check("decrypt opens it: the ECDH was done by the card", s2 == 200 and base64.b64decode(k["data"]["plaintext"]) == plain, (s2, k))
        s3, k3 = transit("decrypt", {"ciphertext": j["data"]["ciphertext"], "context": base64.b64encode(b"probe/other").decode()})
        check("another context is refused (the card was asked, the text did not open)", s3 == 400, (s3, k3))
    lines = [json.loads(x) for x in audit.read_text().splitlines() if x.strip()]
    print("audit results:", [(x["op"], x["result"]) for x in lines])
finally:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
print("stderr at the end:", (d / "nimhsm.err").read_text().strip().splitlines()[-1:])
sys.exit(1 if failed else 0)
