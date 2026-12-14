#!/usr/bin/env python3
"""Clients of `no_cert` (a credential and an address, no client certificate) at hsmgate and at nimhsm: the same requests, the
same answers, on the KMS-JSON face (SigV4) and on the REST face (client secret). Also what the policy does not give them: the Transit
face, a client that shows no certificate and has no `no_cert`, a wrong address, and the block by address after 20 refused signatures.
Needs HSMGATE_BIN, NIMHSM_BIN, HSMGATE_DEV_DIR (made by `hsmgate dev -dir`) and the python `cryptography` package.
"""
import base64
import datetime
import hashlib
import hmac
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
import urllib.parse

from cryptography.hazmat.primitives.asymmetric import ec

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(tempfile.mkdtemp(prefix="nocert"))
failures = []
AKID, SECRET = "AKIDNOCERTNOCERT01", "nocert-nocert-nocert-nocert-nocert-0001"
RID, RSECRET = "restnocert", "rest-nocert-rest-nocert-rest-nocert-001"

nocert = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
nocert.load_verify_locations(str(dev / "clients/ca.pem"))
nocert.minimum_version = ssl.TLSVersion.TLSv1_3


def secret_file(name, text):
    p = work / name
    p.write_text(text)
    p.chmod(0o400)
    return p


def newkey(name):
    return secret_file(name, "%064x\n" % ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value)


kf = {n: newkey(n + ".hex") for n in ("nenc", "nrest", "m2")}
sig_secret = secret_file("sigv4.secret", SECRET + "\n")
rest_secret = secret_file("rest.secret", RSECRET + "\n")
m1 = dev / "soft-key.hex"
base = (dev / "hsmgate.yaml").read_text()


def config(port):
    c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
    c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}" % (work / ("audit-%d.log" % port)), c)
    c = c.replace("keys: {m1: %s}" % m1, "keys: {m1: %s, %s}" % (m1, ", ".join("%s: %s" % (n, p) for n, p in kf.items())))
    c = c.replace("keys:\n  demo:", "keys:\n"
                  "  nenc: {kmsjson: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: nenc}], aad: {mode: fixed}}\n"
                  "  nrest: {kmsrest: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: nrest}], aad: {mode: fixed}}\n"
                  "  demo:", 1)
    c = c.replace("demo-ctx:\n    versions: [{token: soft, label: m1}]", "demo-ctx:\n    versions: [{token: soft, label: m2}]")
    c = c.replace("clients:\n  - name: demo\n    identity: {cn: demo}\n",
                  "kmsjson: {enabled: true}\nkmsrest: {enabled: true}\nclients:\n"
                  "  - name: sdk\n    sigv4: {access_key_id: %s, secret_file: %s, no_cert: true, allow_from: [\"127.0.0.1\"]}\n    keys: {nenc: {ops: [encrypt, decrypt]}}\n"
                  "  - name: restapp\n    oauth: {client_id: %s, secret_file: %s, no_cert: true, allow_from: [\"127.0.0.1/32\"]}\n    keys: {nrest: {ops: [encrypt, decrypt]}}\n"
                  "  - name: elsewhere\n    sigv4: {access_key_id: AKIDELSEWHERE00001, secret_file: %s, no_cert: true, allow_from: [\"10.9.9.0/24\"]}\n    keys: {nenc: {ops: [encrypt]}}\n"
                  "  - name: demo\n    identity: {cn: demo}\n" % (AKID, sig_secret, RID, rest_secret, sig_secret), 1)
    return c


def hm(key, msg):
    return hmac.new(key, msg.encode() if isinstance(msg, str) else msg, hashlib.sha256).digest()


def sign(host, target, body, akid=AKID, secret=SECRET):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz[:8]
    headers = {"content-type": "application/x-amz-json-1.1", "host": host, "x-amz-date": amz, "x-amz-target": target}
    names = sorted(headers)
    canon = "POST\n/\n\n" + "".join("%s:%s\n" % (n, headers[n]) for n in names) + "\n" + ";".join(names) + "\n" + hashlib.sha256(body).hexdigest()
    scope = "%s/local/kms/aws4_request" % date
    to_sign = "AWS4-HMAC-SHA256\n%s\n%s\n%s" % (amz, scope, hashlib.sha256(canon.encode()).hexdigest())
    k = hm(hm(hm(hm(("AWS4" + secret).encode(), date), "local"), "kms"), "aws4_request")
    headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (akid, scope, ";".join(names), hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest())
    return headers


def http_call(port, ctx, method, path, headers, body):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    try:
        c.request(method, path, body, headers)
        r = c.getresponse()
        raw = r.read()
        keep = {k: v.replace(":%d" % port, ":PORT") for k, v in ((k.lower(), v) for k, v in r.getheaders()) if k in ("retry-after", "www-authenticate", "x-amzn-errortype")}
        try:
            j = json.loads(raw)
        except ValueError:
            j = raw.decode(errors="replace")
        return r.status, keep, j
    finally:
        c.close()


def kms(port, op, payload, ctx=nocert, **kw):
    body = json.dumps(payload).encode()
    h = sign("127.0.0.1:%d" % port, "TrentService." + op, body, **kw)
    return http_call(port, ctx, "POST", "/", h, body)


def norm(x):
    if isinstance(x, dict):
        return {k: norm(v) for k, v in x.items() if k not in ("CiphertextBlob", "access_token", "expires_in", "ext_expires_in", "created", "updated")}
    if isinstance(x, list):
        return [norm(v) for v in x]
    if isinstance(x, str):
        return re.sub(r":(30440|30441)", ":PORT", x)
    return x


def check(label, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + label + ("" if cond else ": %s" % (detail,)))
    if not cond:
        failures.append(label)


ports = {"go": 30440, "nim": 30441}
procs = []
try:
    for name, exe in (("go", hsmgate), ("nim", nimhsm)):
        cfg = work / (name + ".yaml")
        cfg.write_text(config(ports[name]))
        procs.append(subprocess.Popen([exe, "serve", "-config", str(cfg)], stderr=open(work / (name + ".err"), "w")))
    time.sleep(2.5)

    def both(label, fn):
        a, b = fn(ports["go"]), fn(ports["nim"])
        same = (a[0], a[1], norm(a[2])) == (b[0], b[1], norm(b[2]))
        print(("ok   " if same else "DIFF ") + label)
        if not same:
            failures.append(label)
            print("   go :", a)
            print("   nim:", b)
        return a, b

    pl = base64.b64encode(b"a key of 24 bytes ok!!").decode()
    a, b = both("kmsjson: encrypt without a certificate", lambda p: kms(p, "Encrypt", {"KeyId": "nenc", "Plaintext": pl}))
    for src, dst in (("go", "nim"), ("nim", "go")):
        st, _, j = kms(ports[src], "Encrypt", {"KeyId": "nenc", "Plaintext": pl})
        st2, _, j2 = kms(ports[dst], "Decrypt", {"CiphertextBlob": j["CiphertextBlob"]})
        check("kmsjson: %s seals, %s opens, both without a certificate" % (src, dst), st == 200 and st2 == 200 and j2["Plaintext"] == pl, (st, st2, j2))
    both("kmsjson: a key the client has no right to", lambda p: kms(p, "Encrypt", {"KeyId": "demo", "Plaintext": pl}))
    both("kmsjson: the credential of another address", lambda p: kms(p, "Encrypt", {"KeyId": "nenc", "Plaintext": pl}, akid="AKIDELSEWHERE00001"))
    both("kmsjson: a client with a certificate and no sigv4 of its own (the cert client has no credential)", lambda p: kms(p, "ListKeys", {}))
    both("kmsjson: no certificate and a wrong secret", lambda p: kms(p, "Encrypt", {"KeyId": "nenc", "Plaintext": pl}, secret="x" * 40))
    # the REST face
    def rest_tok(p, secret=RSECRET):
        return http_call(p, nocert, "POST", "/hsmgate/oauth2/v2.0/token", {"Content-Type": "application/x-www-form-urlencoded"},
                         urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": RID, "client_secret": secret}))
    both("rest: a token without a certificate", lambda p: (lambda r: (r[0], r[1], {"token_type": r[2].get("token_type")}))(rest_tok(p)))
    toks = {n: rest_tok(ports[n])[2]["access_token"] for n in ports}
    def rest_call(n, path, body, method="POST"):
        return http_call(ports[n], nocert, method, path + "?api-version=7.4", {"Authorization": "Bearer " + toks[n], "Content-Type": "application/json"}, json.dumps(body))
    both("rest: get a key without a certificate", lambda p: rest_call({v: k for k, v in ports.items()}[p], "/keys/nrest", None, "GET"))
    st, _, j = rest_call("go", "/keys/nrest/encrypt", {"alg": "A256GCM", "value": "eA"})
    st2, _, j2 = rest_call("nim", "/keys/nrest/decrypt", {"alg": "A256GCM", "value": j["value"]})
    check("rest: go seals, nim opens, without a certificate", st == 200 and st2 == 200 and j2["value"] == "eA", (st, st2, j2))
    both("rest: no bearer, no certificate", lambda p: http_call(p, nocert, "GET", "/keys?api-version=1", {}, None))
    both("rest: a wrong secret", lambda p: rest_tok(p, "y" * 40))
    # the Transit face and what a client without a certificate may not do
    both("transit: no certificate is refused", lambda p: http_call(p, nocert, "PUT", "/v1/transit/encrypt/demo", {}, "{}"))
    # 20 refused signatures from one address block it for a minute (the certless one only)
    for n in ports:
        for _ in range(25):
            kms(ports[n], "Encrypt", {"KeyId": "nenc", "Plaintext": pl}, secret="z" * 40)
    both("kmsjson: blocked by address after the refused signatures", lambda p: kms(p, "Encrypt", {"KeyId": "nenc", "Plaintext": pl}))
    both("rest: blocked by address as well", lambda p: rest_tok(p))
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
