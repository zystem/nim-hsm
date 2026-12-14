#!/usr/bin/env python3
"""Differential test of the REST face: the same requests to hsmgate and to nimhsm (same keys, certificates, policy and
credentials); the answers must be equal (status, the headers that matter, JSON), apart from what is time, a token or the
port in a key identifier. What is random is checked across: sealed, signed or MAC'd by one program, opened or verified by
the other. Run twice: the client proves itself with a secret, then with an RS256 and a PS256 assertion.

Needs HSMGATE_BIN, NIMHSM_BIN, HSMGATE_DEV_DIR (made by `hsmgate dev -dir`) and the python `cryptography` package.
"""
import base64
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(tempfile.mkdtemp(prefix="restdiff"))
failures = []
AUD = "https://kms.example.org/hsmgate/oauth2/v2.0/token"
SECRET = "rest-secret-rest-secret-rest-secret-01"
ID = "restclient"

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(dev / "clients/ca.pem"))
ctx.load_cert_chain(str(dev / "clients/demo.pem"), str(dev / "clients/demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def secret_file(name, text):
    p = work / name
    p.write_text(text)
    p.chmod(0o400)
    return p


def newkey(name):
    return secret_file(name, "%064x\n" % ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value)


kfiles = {n: newkey(n + ".hex") for n in ("rsign", "renc", "rctx", "rmac", "m2")}
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_pem = work / "client.pub"
pub_pem.write_bytes(rsa_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
sec = secret_file("rest.secret", SECRET + "\n")
m1 = dev / "soft-key.hex"
base = (dev / "hsmgate.yaml").read_text()


def config(port, mode):
    c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
    c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}" % (work / ("audit-%s-%d.log" % (mode, port))), c)
    c = c.replace("keys: {m1: %s}" % m1, "keys: {m1: %s, %s}" % (m1, ", ".join("%s: %s" % (n, p) for n, p in kfiles.items())))
    extra = (
        "  rsign: {kmsrest: true, kmsjson_usage: sign_verify, versions: [{token: soft, label: rsign}], aad: {mode: fixed}}\n"
        "  renc: {kmsrest: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: renc}], aad: {mode: fixed}, max_bytes: 64}\n"
        "  rctx: {kmsrest: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: rctx}], aad: {mode: context, allow: [\"ctx/\"]}}\n"
        "  rmac: {kmsrest: true, kmsjson_usage: generate_verify_mac, versions: [{token: soft, label: rmac}], aad: {mode: fixed}}\n")
    c = c.replace("keys:\n  demo:", "keys:\n" + extra + "  demo:", 1)
    c = c.replace("demo-ctx:\n    versions: [{token: soft, label: m1}]", "demo-ctx:\n    versions: [{token: soft, label: m2}]")
    cred = ("oauth: {client_id: %s, secret_file: %s}" % (ID, sec)) if mode == "secret" else ("oauth: {client_id: %s, public_key_file: %s}" % (ID, pub_pem))
    aud = "" if mode == "secret" else "  audiences: [\"%s\"]\n" % AUD
    c = c.replace("clients:\n  - name: demo\n    identity: {cn: demo}\n",
                  "kmsrest: {enabled: true, tenant: hsmgate%s}\nclients:\n  - name: demo\n    identity: {cn: demo}\n    %s\n" % ("" if mode == "secret" else ", audiences: [\"%s\"]" % AUD, cred), 1)
    c = c.replace("      demo: {ops: [encrypt, decrypt, rewrap]}\n",
                  "      demo: {ops: [encrypt, decrypt, rewrap]}\n      rsign: {ops: [sign, verify]}\n      renc: {ops: [encrypt, decrypt]}\n"
                  "      rctx: {ops: [encrypt, decrypt], contexts: [\"ctx/\"]}\n      rmac: {ops: [generate_mac, verify_mac]}\n", 1)
    return c


def call(port, method, path, headers=None, body=None):
    h = dict(headers or {})
    data = body.encode() if isinstance(body, str) else body
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    c.request(method, path, data, h)
    r = c.getresponse()
    raw = r.read()
    keep = {k: v.replace(":%d" % port, ":PORT") for k, v in ((k.lower(), v) for k, v in r.getheaders()) if k in ("www-authenticate", "retry-after", "cache-control", "content-type")}
    c.close()
    try:
        j = json.loads(raw)
    except ValueError:
        j = raw.decode(errors="replace")
    return r.status, keep, j


def norm(x, port):
    if isinstance(x, dict):
        return {k: norm(v, port) for k, v in x.items() if k not in ("created", "updated", "access_token", "expires_in", "ext_expires_in")}
    if isinstance(x, list):
        return [norm(v, port) for v in x]
    if isinstance(x, str):
        return x.replace(":%d" % port, ":PORT")
    return x


def jwt(alg, claims, key=rsa_key):
    hdr = b64u(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    pl = b64u(json.dumps(claims).encode())
    msg = (hdr + "." + pl).encode()
    if alg == "RS256":
        sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "PS256":
        sig = key.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    else:
        sig = b"x" * 256
    return hdr + "." + pl + "." + b64u(sig)


def claims(**kw):
    now = int(time.time())
    c = {"iss": ID, "sub": ID, "aud": AUD, "iat": now, "exp": now + 300}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def form(d):
    return urllib.parse.urlencode(d)


FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def run(mode, ports):
    out = []

    def both(label, fn):
        a, b = fn(ports["go"]), fn(ports["nim"])
        same = (a[0], a[1], norm(a[2], ports["go"])) == (b[0], b[1], norm(b[2], ports["nim"]))
        print(("ok   " if same else "DIFF ") + "[%s] %s" % (mode, label))
        if not same:
            failures.append("%s/%s" % (mode, label))
            print("   go :", a)
            print("   nim:", b)
        return a, b

    def tok(port, d):
        return call(port, "POST", "/hsmgate/oauth2/v2.0/token", FORM, form(d))

    both("discovery", lambda p: call(p, "GET", "/hsmgate/v2.0/.well-known/openid-configuration"))
    both("token: GET is refused", lambda p: call(p, "GET", "/hsmgate/oauth2/v2.0/token"))
    both("token: a JSON body is refused", lambda p: call(p, "POST", "/hsmgate/oauth2/v2.0/token", {"Content-Type": "application/json"}, "{}"))
    both("token: another grant", lambda p: tok(p, {"grant_type": "password"}))
    both("token: unknown client id", lambda p: tok(p, {"grant_type": "client_credentials", "client_id": "nobody", "client_secret": SECRET}))
    if mode == "secret":
        both("token: wrong secret", lambda p: tok(p, {"grant_type": "client_credentials", "client_id": ID, "client_secret": "x" * 40}))
        both("token: no secret", lambda p: tok(p, {"grant_type": "client_credentials", "client_id": ID}))
    else:
        both("token: a secret for a client with a key", lambda p: tok(p, {"grant_type": "client_credentials", "client_id": ID, "client_secret": SECRET}))
        T = "assertion"
        def asr(c, alg="RS256", **extra):
            d = {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": jwt(alg, c)}
            d.update(extra)
            return lambda p: tok(p, d)
        both("token: wrong assertion type", lambda p: tok(p, {"grant_type": "client_credentials", "client_assertion_type": "x", "client_assertion": jwt("RS256", claims())}))
        both("token: wrong audience", asr(claims(aud="https://other.example/")))
        both("token: audience in a list", lambda p: tok(p, {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": jwt("RS256", claims(aud=["x", AUD]))}))
        both("token: another subject", asr(claims(sub="someone-else")))
        both("token: no subject", asr(claims(sub=None)))
        both("token: expired", asr(claims(iat=int(time.time()) - 7200, exp=int(time.time()) - 3600)))
        both("token: too long a life", asr(claims(exp=int(time.time()) + 100000)))
        both("token: nbf instead of iat", asr(claims(iat=None, nbf=int(time.time()))))
        both("token: not signed by the key", asr(claims(), key=rsa.generate_private_key(public_exponent=65537, key_size=2048)) if False else
             (lambda p: tok(p, {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                "client_assertion": jwt("RS256", claims(), key=rsa.generate_private_key(public_exponent=65537, key_size=2048))})))
        both("token: alg none", lambda p: tok(p, {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                                  "client_assertion": jwt("none", claims())}))
        both("token: a client id that is not the issuer", asr(claims(), client_id="other"))
        both("token: garbage assertion", lambda p: tok(p, {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": "a.b.c"}))

    def good(p):
        if mode == "secret":
            return tok(p, {"grant_type": "client_credentials", "client_id": ID, "client_secret": SECRET})
        return tok(p, {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": jwt("RS256", claims())})
    tokens = {}
    for n, p in ports.items():
        st, _, j = good(p)
        assert st == 200 and j["token_type"] == "Bearer", (n, st, j)
        tokens[n] = j["access_token"]
    if mode == "assertion":
        both("token: PS256 works", lambda p: (lambda r: (r[0], r[1], {"token_type": r[2].get("token_type")}))(tok(p, {
            "grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": jwt("PS256", claims())})))
    port_of = {v: k for k, v in ports.items()}

    def api(method, path, body=None, auth=True, version=True):
        def f(p):
            n = port_of[p]
            h = {"Authorization": "Bearer " + tokens[n]} if auth else {}
            if body is not None:
                h["Content-Type"] = "application/json"
            q = ("&" if "?" in path else "?") + "api-version=7.4" if version else ""
            return call(p, method, path + q, h, json.dumps(body) if not isinstance(body, str) else body)
        return f

    both("no bearer: 401 with the challenge", api("GET", "/keys", auth=False))
    both("a bad bearer", lambda p: call(p, "GET", "/keys?api-version=1", {"Authorization": "Bearer hg.nope"}))
    both("api-version is required", api("GET", "/keys", version=False))
    both("list keys", api("GET", "/keys"))
    both("get a signing key (JWK)", api("GET", "/keys/rsign"))
    both("get a key with the version", api("GET", "/keys/rsign/00000000000000000000000000000001"))
    both("a version that does not exist", api("GET", "/keys/rsign/00000000000000000000000000000002"))
    both("a malformed version", api("GET", "/keys/rsign/zz"))
    both("get a symmetric key", api("GET", "/keys/renc"))
    both("get a MAC key", api("GET", "/keys/rmac"))
    both("a key that does not exist", api("GET", "/keys/nokey"))
    both("a key of another face", api("GET", "/keys/demo"))
    both("versions", api("GET", "/keys/rsign/versions"))
    both("unknown path", api("GET", "/keys/rsign/a/b/c"))
    both("wrong method", api("DELETE", "/keys/rsign"))
    both("POST to get", api("POST", "/keys/rsign", {}))
    digest = b64u(hashlib.sha256(b"x").digest())
    both("sign: bad base64", api("POST", "/keys/rsign/sign", {"alg": "ES256", "value": "!!"}))
    both("sign: another algorithm", api("POST", "/keys/rsign/sign", {"alg": "RS256", "value": digest}))
    both("sign: a digest of the wrong size", api("POST", "/keys/rsign/sign", {"alg": "ES256", "value": b64u(b"short")}))
    both("sign: not JSON", api("POST", "/keys/rsign/sign", "{nope"))
    both("sign: empty body", api("POST", "/keys/rsign/sign", ""))
    both("sign on a symmetric key", api("POST", "/keys/renc/sign", {"alg": "ES256", "value": digest}))
    both("verify: a signature of the wrong length", api("POST", "/keys/rsign/verify", {"alg": "ES256", "digest": digest, "value": b64u(b"x" * 10)}))
    both("verify: a signature that is not valid", api("POST", "/keys/rsign/verify", {"alg": "ES256", "digest": digest, "value": b64u(b"\x01" * 64)}))
    both("mac sign", api("POST", "/keys/rmac/sign", {"alg": "HS256", "value": b64u(b"hello")}))
    both("mac sign: ES256 on a MAC key", api("POST", "/keys/rmac/sign", {"alg": "ES256", "value": b64u(b"hello")}))
    mac = call(ports["go"], "POST", "/keys/rmac/sign?api-version=1", {"Authorization": "Bearer " + tokens["go"], "Content-Type": "application/json"},
               json.dumps({"alg": "HS256", "value": b64u(b"hello")}))[2]["value"]
    both("mac verify: valid", api("POST", "/keys/rmac/verify", {"alg": "HS256", "digest": b64u(b"hello"), "value": mac}))
    both("mac verify: not valid", api("POST", "/keys/rmac/verify", {"alg": "HS256", "digest": b64u(b"hellp"), "value": mac}))
    both("encrypt: another algorithm", api("POST", "/keys/renc/encrypt", {"alg": "RSA-OAEP", "value": b64u(b"x")}))
    both("encrypt: empty value", api("POST", "/keys/renc/encrypt", {"alg": "A256GCM", "value": ""}))
    both("encrypt: too large for the key", api("POST", "/keys/renc/encrypt", {"alg": "A256GCM", "value": b64u(b"x" * 65)}))
    both("encrypt: aad on a fixed key", api("POST", "/keys/renc/encrypt", {"alg": "A256GCM", "value": b64u(b"x"), "aad": b64u(b"a")}))
    both("encrypt: a context key needs aad", api("POST", "/keys/rctx/encrypt", {"alg": "A256GCM", "value": b64u(b"x")}))
    both("encrypt: aad outside allow", api("POST", "/keys/rctx/encrypt", {"alg": "A256GCM", "value": b64u(b"x"), "aad": b64u(b"other/a")}))
    both("decrypt: garbage", api("POST", "/keys/renc/decrypt", {"alg": "A256GCM", "value": b64u(b"garbage")}))
    both("rng: bad count", api("POST", "/rng", {"count": 0}))
    both("rng: too many", api("POST", "/rng", {"count": 129}))
    both("rng: no count", api("POST", "/rng", {}))
    both("count as a string", api("POST", "/rng", {"count": "8"}))

    def ok(label, cond, detail=""):
        print(("ok   " if cond else "FAIL ") + "[%s] %s" % (mode, label) + ("" if cond else ": %s" % (detail,)))
        if not cond:
            failures.append("%s/%s" % (mode, label))

    def at(n, method, path, body):
        h = {"Authorization": "Bearer " + tokens[n], "Content-Type": "application/json"}
        return call(ports[n], method, path + "?api-version=7.4", h, json.dumps(body))

    for src, dst in (("go", "nim"), ("nim", "go")):
        pl = b64u(b"a data key of 24 bytes!!")
        for key, aad in (("renc", None), ("rctx", b64u(b"ctx/a"))):
            body = {"alg": "A256GCM", "value": pl}
            if aad:
                body["aad"] = aad
            st, _, j = at(src, "POST", "/keys/%s/encrypt" % key, body)
            st2, _, j2 = at(dst, "POST", "/keys/%s/decrypt" % key, {"alg": "A256GCM", "value": j["value"], **({"aad": aad} if aad else {})}) if st == 200 else (0, 0, {})
            ok("%s seals %s, %s opens" % (src, key, dst), st == 200 and st2 == 200 and j2["value"] == pl, (st, st2, j, j2))
        st, _, j = at(src, "POST", "/keys/renc/wrapkey", {"alg": "A256KW", "value": pl})
        st2, _, j2 = at(dst, "POST", "/keys/renc/unwrapkey", {"alg": "A256KW", "value": j["value"]}) if st == 200 else (0, 0, {})
        ok("%s wraps, %s unwraps" % (src, dst), st2 == 200 and j2["value"] == pl)
        st, _, j = at(src, "POST", "/keys/rctx/encrypt", {"alg": "A256GCM", "value": pl, "aad": b64u(b"ctx/a")})
        st2, _, j2 = at(dst, "POST", "/keys/rctx/decrypt", {"alg": "A256GCM", "value": j["value"], "aad": b64u(b"ctx/b")})
        ok("%s refuses another aad of %s's blob" % (dst, src), st2 == 400, (st2, j2))
        st, _, j = at(src, "POST", "/keys/rsign/sign", {"alg": "ES256", "value": digest})
        st2, _, j2 = at(dst, "POST", "/keys/rsign/verify", {"alg": "ES256", "digest": digest, "value": j["value"]}) if st == 200 else (0, 0, {})
        ok("%s signs, %s verifies (r||s of 64 bytes)" % (src, dst), st2 == 200 and j2["value"] is True and len(unb64u(j["value"])) == 64, (st, st2, j, j2))
        st, _, j = at(src, "POST", "/rng", {"count": 16})
        ok("%s rng gives 16 bytes" % src, st == 200 and len(unb64u(j["value"])) == 16)
    # the signature verifies with the JWK that the face publishes, by a library
    st, _, jwk = at("nim", "GET", "/keys/rsign", None) if False else call(ports["nim"], "GET", "/keys/rsign?api-version=1", {"Authorization": "Bearer " + tokens["nim"]})
    st, _, sj = at("nim", "POST", "/keys/rsign/sign", {"alg": "ES256", "value": digest})
    x, y = unb64u(jwk["key"]["x"]), unb64u(jwk["key"]["y"])
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    raw = unb64u(sj["value"])
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature, Prehashed
    try:
        pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")), hashlib.sha256(b"x").digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
        ok("nim's signature verifies with the published JWK (cryptography)", True)
    except Exception as e:
        ok("nim's signature verifies with the published JWK (cryptography)", False, e)


for mode, p0 in (("secret", 26440), ("assertion", 26450)):
    ports = {"go": p0, "nim": p0 + 1}
    for name, port in ports.items():
        (work / ("%s-%s.yaml" % (mode, name))).write_text(config(port, mode))
    servers = []
    try:
        for name in ("go", "nim"):
            exe = hsmgate if name == "go" else nimhsm
            servers.append(subprocess.Popen([exe, "serve", "-config", str(work / ("%s-%s.yaml" % (mode, name)))], stderr=open(work / ("%s-%s.err" % (mode, name)), "w")))
        time.sleep(2)
        run(mode, ports)
    finally:
        for p in servers:
            p.send_signal(signal.SIGTERM)
        for p in servers:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
print("work dir:", work)
print("%d failures" % len(failures))
sys.exit(1 if failures else 0)
