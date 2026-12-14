#!/usr/bin/env python3
"""Differential test of the KMS-JSON face: the same signed requests go to hsmgate and to nimhsm
(same soft keys, certificates and policy), and the answers must be equal (status, error type and
JSON, apart from the fields that are time or identity of the process).

Needs HSMGATE_BIN, NIMHSM_BIN, HSMGATE_DEV_DIR (a directory made by `hsmgate dev -dir`) and the
python `cryptography` package (to make a P-256 key for DeriveSharedSecret and to check the answer).
Exit status 1 when an answer differs or a check fails.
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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

hsmgate = os.environ["HSMGATE_BIN"]
nimhsm = os.environ["NIMHSM_BIN"]
dev = pathlib.Path(os.environ["HSMGATE_DEV_DIR"])
work = pathlib.Path(tempfile.mkdtemp(prefix="kmsdiff"))

AKID = "AKIDEXAMPLEEXAMPLE1"
SECRET = "s3cret-s3cret-s3cret-s3cret-0123"


def write_secret(name, text):
    p = work / name
    p.write_text(text)
    p.chmod(0o400)
    return p


# a key of its own for the face (no two keys may share a private key when the face is in use)
priv = ec.generate_private_key(ec.SECP256R1())
def newkey(name):
    return write_secret(name, "%064x\n" % ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value)


kfiles = {n: newkey(n + ".hex") for n in ("enc", "encctx", "sig", "mac", "mac384")}
keyfile = write_secret("kms.hex", "%064x\n" % priv.private_numbers().private_value)
ctxfile = write_secret("ctx.hex", "%064x\n" % ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value)
secfile = write_secret("sigv4.secret", SECRET + "\n")
m1 = dev / "soft-key.hex"
base = (dev / "hsmgate.yaml").read_text()


def config(port):
    c = base.replace("127.0.0.1:8443", "127.0.0.1:%d" % port)
    c = re.sub(r"audit: \{file: [^}]*\}", "audit: {file: %s}" % (work / ("audit-%d.log" % port)), c)
    c = c.replace("keys: {m1: %s}" % m1, "keys: {m1: %s, kms: %s, m2: %s, %s}" % (m1, keyfile, ctxfile, ", ".join("%s: %s" % (n, p) for n, p in kfiles.items())))
    c = c.replace("demo-ctx:\n    versions: [{token: soft, label: m1}]", "demo-ctx:\n    versions: [{token: soft, label: m2}]")
    extra_keys = (
        "  enc: {kmsjson: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: enc}], aad: {mode: fixed}, max_bytes: 64}\n"
        "  encctx: {kmsjson: true, kmsjson_usage: encrypt_decrypt, versions: [{token: soft, label: encctx}], aad: {mode: context, allow: [\"purpose=\"]}}\n"
        "  sig: {kmsjson: true, kmsjson_usage: sign_verify, versions: [{token: soft, label: sig}], aad: {mode: fixed}}\n"
        "  mac: {kmsjson: true, kmsjson_usage: generate_verify_mac, versions: [{token: soft, label: mac}], aad: {mode: fixed}}\n"
        "  mac384: {kmsjson: true, kmsjson_usage: generate_verify_mac, mac_hash: sha384, versions: [{token: soft, label: mac384}], aad: {mode: fixed}}\n")
    c = c.replace("keys:\n  demo:", "keys:\n" + extra_keys + "  etcd: {kmsjson: true, versions: [{token: soft, label: kms}], aad: {mode: fixed}}\n  demo:", 1)
    c = c.replace("clients:\n  - name: demo\n    identity: {cn: demo}\n",
                  "kmsjson: {enabled: true, region: local}\nclients:\n  - name: demo\n    identity: {cn: demo}\n"
                  "    sigv4: {access_key_id: %s, secret_file: %s}\n" % (AKID, secfile), 1)
    c = c.replace("      demo: {ops: [encrypt, decrypt, rewrap]}\n", "      demo: {ops: [encrypt, decrypt, rewrap]}\n      etcd: {ops: [derive]}\n      enc: {ops: [encrypt, decrypt]}\n      encctx: {ops: [encrypt, decrypt], contexts: [\"purpose=\"]}\n      sig: {ops: [sign, verify]}\n      mac: {ops: [generate_mac, verify_mac]}\n      mac384: {ops: [generate_mac, verify_mac]}\n", 1)
    return c


ports = {"go": 24443, "nim": 24444}
for name, port in ports.items():
    (work / ("%s.yaml" % name)).write_text(config(port))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(str(dev / "clients/ca.pem"))
ctx.load_cert_chain(str(dev / "clients/demo.pem"), str(dev / "clients/demo.key"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3


def hm(key, msg):
    return hmac.new(key, msg.encode() if isinstance(msg, str) else msg, hashlib.sha256).digest()


def sign(host, target, body, akid=AKID, secret=SECRET, when=None):
    now = when or datetime.datetime.now(datetime.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz[:8]
    headers = {"content-type": "application/x-amz-json-1.1", "host": host, "x-amz-date": amz, "x-amz-target": target}
    names = sorted(headers)
    canon = "POST\n/\n\n" + "".join("%s:%s\n" % (n, headers[n]) for n in names) + "\n" + ";".join(names) + "\n" + hashlib.sha256(body).hexdigest()
    scope = "%s/local/kms/aws4_request" % date
    to_sign = "AWS4-HMAC-SHA256\n%s\n%s\n%s" % (amz, scope, hashlib.sha256(canon.encode()).hexdigest())
    k = hm(hm(hm(hm(("AWS4" + secret).encode(), date), "local"), "kms"), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (akid, scope, ";".join(names), sig)
    return headers


def call(port, op, payload, **kw):
    body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
    host = "127.0.0.1:%d" % port
    h = sign(host, "TrentService." + op, body, **kw)
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    c.request("POST", "/", body, h)
    r = c.getresponse()
    data = r.read()
    c.close()
    try:
        j = json.loads(data)
    except ValueError:
        j = data.decode(errors="replace")
    return r.status, r.getheader("x-amzn-ErrorType"), r.getheader("X-Hsmgate-Retryable"), j


def normal(j):
    if isinstance(j, dict):
        return {k: normal(v) for k, v in j.items() if k not in ("CreationDate", "LastUpdatedDate")}
    if isinstance(j, list):
        return [normal(x) for x in j]
    return j


peer = ec.generate_private_key(ec.SECP256R1())
peer_der = peer.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
peer_b64 = base64.b64encode(peer_der).decode()
ARN = "arn:hsmgate:kms:local:000000000000:key/etcd"
other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
offcurve = bytes(peer_der[:-64]) + bytes(64)

cases = [
    ("GetPublicKey", {"KeyId": "etcd"}),
    ("GetPublicKey", {"KeyId": "alias/etcd"}),
    ("GetPublicKey", {"KeyId": ARN}),
    ("GetPublicKey", {"KeyId": "etcd@1"}),
    ("GetPublicKey", {"KeyId": "etcd@2"}),
    ("GetPublicKey", {"KeyId": "nokey"}),
    ("GetPublicKey", {"KeyId": "demo"}),
    ("DescribeKey", {"KeyId": "etcd"}),
    ("ListKeys", {}),
    ("ListAliases", {}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64}),
    ("DeriveSharedSecret", {"KeyId": ARN, "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64, "DryRun": True}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "XX", "PublicKey": peer_b64}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": "!!"}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": base64.b64encode(offcurve).decode()}),
    ("DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64, "Recipient": {"x": 1}}),
    ("DeriveSharedSecret", {"KeyId": "demo", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64}),
    ("DeriveSharedSecret", b"{not json"),
    ("Unheard", {}),
    ("GenerateRandom", {}),
    ("GenerateRandom", {"NumberOfBytes": 0}),
    ("GenerateRandom", {"NumberOfBytes": 2000}),
    ("GenerateRandom", {"NumberOfBytes": "8"}),
    ("DescribeKey", {"KeyId": "enc"}),
    ("DescribeKey", {"KeyId": "sig"}),
    ("DescribeKey", {"KeyId": "mac"}),
    ("DescribeKey", {"KeyId": "mac384"}),
    ("GetPublicKey", {"KeyId": "enc"}),
    ("GetPublicKey", {"KeyId": "sig"}),
    ("DeriveSharedSecret", {"KeyId": "sig", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": ""}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": base64.b64encode(b"x" * 65).decode()}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "EncryptionContext": {"a": "b"}}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "EncryptionAlgorithm": "NOPE"}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "DryRun": True}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": 7}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "!!!"}),
    ("Encrypt", {"KeyId": "encctx", "Plaintext": "eA=="}),
    ("Encrypt", {"KeyId": "encctx", "Plaintext": "eA==", "EncryptionContext": {"other": "x"}}),
    ("Encrypt", {"KeyId": "etcd", "Plaintext": "eA=="}),
    ("Decrypt", {"CiphertextBlob": "AAAA"}),
    ("Decrypt", {"CiphertextBlob": base64.b64encode(b"HGK2\x03enc\x00\x01ecies2.x").decode(), "KeyId": "encctx"}),
    ("GenerateDataKey", {"KeyId": "enc", "KeySpec": "AES_256", "NumberOfBytes": 3}),
    ("GenerateDataKey", {"KeyId": "enc"}),
    ("GenerateDataKey", {"KeyId": "enc", "NumberOfBytes": 2000}),
    ("GenerateDataKey", {"KeyId": "enc", "KeySpec": "AES_999"}),
    ("ReEncrypt", {"CiphertextBlob": "AAAA"}),
    ("Sign", {"KeyId": "sig", "Message": "", "SigningAlgorithm": "ECDSA_SHA_256"}),
    ("Sign", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_384"}),
    ("Sign", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "NOPE"}),
    ("Sign", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256", "MessageType": "DIGEST"}),
    ("Sign", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256", "MessageType": "WHAT"}),
    ("Sign", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256", "DryRun": True}),
    ("Sign", {"KeyId": "enc", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256"}),
    ("Verify", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256", "Signature": "AAAA"}),
    ("Verify", {"KeyId": "sig", "Message": "eA==", "SigningAlgorithm": "ECDSA_SHA_256", "Signature": ""}),
    ("GenerateMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256"}),
    ("GenerateMac", {"KeyId": "mac384", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_384"}),
    ("GenerateMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_512"}),
    ("GenerateMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "NOPE"}),
    ("GenerateMac", {"KeyId": "mac", "Message": "", "MacAlgorithm": "HMAC_SHA_256"}),
    ("GenerateMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256", "DryRun": True}),
    ("VerifyMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256", "Mac": "AAAA"}),
    ("VerifyMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256", "Mac": ""}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "Recipient": {"x": 1}}),
    ("Encrypt", {"KeyId": "enc", "Plaintext": "eA==", "CustomKeyStoreId": "cks-1"}),
]
extra = [
    ("unknown access key", "GetPublicKey", {"KeyId": "etcd"}, {"akid": "AKIDOTHEROTHEROTHER1"}),
    ("wrong secret", "GetPublicKey", {"KeyId": "etcd"}, {"secret": "x" * 32}),
    ("old date", "GetPublicKey", {"KeyId": "etcd"},
     {"when": datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)}),
]

servers = []
failures = []
try:
    for name in ("go", "nim"):
        exe = hsmgate if name == "go" else nimhsm
        servers.append(subprocess.Popen([exe, "serve", "-config", str(work / ("%s.yaml" % name))],
                                        stderr=open(work / ("%s.err" % name), "w")))
    time.sleep(2)
    for op, payload in cases:
        a, b = (call(ports[n], op, payload) for n in ("go", "nim"))
        same = a[0] == b[0] and a[1] == b[1] and a[2] == b[2] and normal(a[3]) == normal(b[3])
        print(("ok   " if same else "DIFF ") + op + " " + (json.dumps(payload)[:70] if not isinstance(payload, bytes) else "bad json"))
        if not same:
            failures.append(op)
            print("   go :", a)
            print("   nim:", b)
    for label, op, payload, kw in extra:
        a, b = (call(ports[n], op, payload, **{("akid" if k == "akid" else k): v for k, v in kw.items()}) for n in ("go", "nim"))
        same = a[0] == b[0] and a[1] == b[1] and normal(a[3]) == normal(b[3])
        print(("ok   " if same else "DIFF ") + label)
        if not same:
            failures.append(label)
            print("   go :", a)
            print("   nim:", b)
    # what is random or randomized is checked across: made by one server, accepted by the other
    def ok(n, label, cond):
        print(("ok   " if cond else "FAIL ") + label)
        if not cond:
            failures.append(label)
    for src, dst in (("go", "nim"), ("nim", "go")):
        sp, dp = ports[src], ports[dst]
        pl = base64.b64encode(b"a data key of 24 bytes!!").decode()
        st, _, _, j = call(sp, "Encrypt", {"KeyId": "enc", "Plaintext": pl})
        st2, _, _, j2 = call(dp, "Decrypt", {"CiphertextBlob": j["CiphertextBlob"]}) if st == 200 else (0, 0, 0, {})
        ok(0, "%s seals, %s opens (fixed key, no KeyId)" % (src, dst), st == 200 and st2 == 200 and j2["Plaintext"] == pl)
        st, _, _, j = call(sp, "Encrypt", {"KeyId": "encctx", "Plaintext": pl, "EncryptionContext": {"purpose": "dek", "z": "1"}})
        st2, _, _, j2 = call(dp, "Decrypt", {"CiphertextBlob": j["CiphertextBlob"], "EncryptionContext": {"z": "1", "purpose": "dek"}}) if st == 200 else (0, 0, 0, {})
        ok(0, "%s seals, %s opens (context key, order of pairs differs)" % (src, dst), st == 200 and st2 == 200 and j2["Plaintext"] == pl)
        st3, t3, _, _ = call(dp, "Decrypt", {"CiphertextBlob": j["CiphertextBlob"], "EncryptionContext": {"purpose": "other"}})
        ok(0, "%s refuses another context of %s's blob" % (dst, src), st3 == 400 and t3 == "InvalidCiphertextException")
        st, _, _, j = call(sp, "ReEncrypt", {"CiphertextBlob": call(sp, "Encrypt", {"KeyId": "enc", "Plaintext": pl})[3]["CiphertextBlob"], "DestinationKeyId": "enc"})
        st2, _, _, j2 = call(dp, "Decrypt", {"CiphertextBlob": j["CiphertextBlob"]}) if st == 200 else (0, 0, 0, {})
        ok(0, "%s re-encrypts, %s opens" % (src, dst), st == 200 and st2 == 200 and j2["Plaintext"] == pl)
        st, _, _, j = call(sp, "GenerateDataKey", {"KeyId": "enc", "KeySpec": "AES_256"})
        st2, _, _, j2 = call(dp, "Decrypt", {"CiphertextBlob": j["CiphertextBlob"]}) if st == 200 else (0, 0, 0, {})
        ok(0, "%s makes a data key, %s opens it" % (src, dst), st == 200 and st2 == 200 and j2["Plaintext"] == j["Plaintext"] and len(base64.b64decode(j["Plaintext"])) == 32)
        msg = base64.b64encode(b"sign me").decode()
        st, _, _, j = call(sp, "Sign", {"KeyId": "sig", "Message": msg, "SigningAlgorithm": "ECDSA_SHA_256"})
        sig = j.get("Signature") if st == 200 else None
        st2, _, _, j2 = call(dp, "Verify", {"KeyId": "sig", "Message": msg, "SigningAlgorithm": "ECDSA_SHA_256", "Signature": sig}) if sig else (0, 0, 0, {})
        ok(0, "%s signs, %s verifies" % (src, dst), st2 == 200 and j2.get("SignatureValid") is True)
        st3, t3, _, _ = call(dp, "Verify", {"KeyId": "sig", "Message": base64.b64encode(b"another").decode(), "SigningAlgorithm": "ECDSA_SHA_256", "Signature": sig})
        ok(0, "%s refuses the signature on another message" % dst, st3 == 400 and t3 == "KMSInvalidSignatureException")
        st, _, _, j = call(sp, "GenerateMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256"})
        st2, _, _, j2 = call(dp, "VerifyMac", {"KeyId": "mac", "Message": "aGVsbG8=", "MacAlgorithm": "HMAC_SHA_256", "Mac": j["Mac"]}) if st == 200 else (0, 0, 0, {})
        ok(0, "%s makes a MAC, %s verifies" % (src, dst), st2 == 200 and j2.get("MacValid") is True)
    # the signature verifies with the public key the face publishes (checked locally)
    st, _, _, pj = call(ports["nim"], "GetPublicKey", {"KeyId": "sig"})
    st, _, _, sj = call(ports["nim"], "Sign", {"KeyId": "sig", "Message": base64.b64encode(b"local").decode(), "SigningAlgorithm": "ECDSA_SHA_256"})
    pub = serialization.load_der_public_key(base64.b64decode(pj["PublicKey"]))
    try:
        pub.verify(base64.b64decode(sj["Signature"]), b"local", ec.ECDSA(__import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256()))
        ok(0, "nim's signature verifies with a library (cryptography)", True)
    except Exception as e:
        ok(0, "nim's signature verifies with a library (cryptography): %s" % e, False)
    # the shared secret is the real ECDH of the key: check it against a local ECDH
    st, _, _, j = call(ports["nim"], "DeriveSharedSecret", {"KeyId": "etcd", "KeyAgreementAlgorithm": "ECDH", "PublicKey": peer_b64})
    local = peer.exchange(ec.ECDH(), priv.public_key())
    good = st == 200 and base64.b64decode(j["SharedSecret"]) == local
    print(("ok   " if good else "FAIL ") + "nim's shared secret equals a local ECDH")
    if not good:
        failures.append("ecdh")
finally:
    for p in servers:
        p.send_signal(signal.SIGTERM)
    for p in servers:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
print("work dir:", work)
sys.exit(1 if failures else 0)
