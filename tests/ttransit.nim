import ./testlib
import std/[json, unittest, os, tables, strutils, posix, options]
import
  ../src/nimhsm/
    [config, backend, keyops, policy, audit, gate, transit, http, ecies, b64, crypto]

let root = currentSourcePath().parentDir.parentDir
let vec = parseFile(root / "testdata/vectors/ecies2.json")
let dir = getTempDir() / "nimhsm-ttransit"
removeDir dir
createDir dir
let keyFile = dir / "soft-key.hex"
writeFile(keyFile, vec["master"]["private_hex"].getStr & "\n")
discard chmod(keyFile.cstring, 0o400)
let auditFile = dir / "audit.log"

let yaml =
  """
listen: 127.0.0.1:8443
tokens:
  - {name: soft, type: soft, keys: {m1: """ &
  keyFile & """}}
keys:
  bao-seal:
    versions: [{token: soft, label: m1}]
    aad: {mode: fixed}
  limited:
    versions: [{token: soft, label: m1}]
    aad: {mode: fixed}
  ctx:
    versions: [{token: soft, label: m1}]
    aad: {mode: context, allow: ["cinim/dek/v1|"]}
    max_bytes: 64
clients:
  - name: demo
    identity: {cn: demo}
    keys:
      bao-seal: {ops: [encrypt, decrypt, rewrap], per_minute: 1000}
      limited: {ops: [encrypt], per_minute: 3}
      ctx: {ops: [encrypt, decrypt], contexts: ["cinim/dek/v1|org-1"]}
  - name: other
    identity: {cn: other}
    keys:
      ctx: {ops: [encrypt]}
"""
let cfg = parseConfig(yaml)
var toks: Tokens
toks["soft"] = newSoftToken("soft", cfg.tokens[0].keys)
proc ident(p: Peer): (string, bool) {.gcsafe.} =
  case p.remoteAddr
  of "demo":
    ("demo", true)
  of "other":
    ("other", true)
  else:
    ("", false)

let gen = Generation(cfg: cfg, tokens: toks, policy: newPolicy(cfg), identify: ident)
let face =
  newFace(gen, newAuditLog(auditFile, false, false), newGate(8, 2000), "v0.0.1-test")

proc call(meth, path, body: string, who = "demo"): HttpResponse =
  face.serve(
    HttpRequest(meth: meth, path: path, body: body),
    Peer(remoteAddr: who, verified: true),
  )

proc data(r: HttpResponse): JsonNode =
  parseJson(r.body)["data"]

proc errs(r: HttpResponse): string =
  parseJson(r.body)["errors"][0].getStr

suite "transit":
  test "a ciphertext made by hsmgate opens":
    for c in vec["valid"]:
      if c["name"].getStr == "openbao-seal":
        let ct = "vault:v1:" & b64encode(cast[seq[byte]](c["wrapped"].getStr))
        let r = call("PUT", "/v1/transit/decrypt/bao-seal", $(%*{"ciphertext": ct}))
        check r.status == 200
        var plain: seq[byte]
        check b64decode(r.data["plaintext"].getStr, plain)
        check toHex(plain) == c["plain_hex"].getStr
  test "encrypt, decrypt, rewrap":
    let pt = b64encode(cast[seq[byte]]("0123456789abcdef0123456789abcdef"))
    let e = call("PUT", "/v1/transit/encrypt/bao-seal", $(%*{"plaintext": pt}))
    check e.status == 200
    check e.data["key_version"].getInt == 1
    let ct = e.data["ciphertext"].getStr
    check ct.startsWith("vault:v1:")
    check ct.len == 441 # a 32-byte key, as transit.md says
    check call("PUT", "/v1/transit/decrypt/bao-seal", $(%*{"ciphertext": ct})).data[
      "plaintext"
    ].getStr == pt
    let rw = call("PUT", "/v1/transit/rewrap/bao-seal", $(%*{"ciphertext": ct}))
    check rw.status == 200
    check call(
      "PUT",
      "/v1/transit/decrypt/bao-seal",
      $(%*{"ciphertext": rw.data["ciphertext"].getStr}),
    ).data["plaintext"].getStr == pt
  test "deny by default looks the same for a missing key":
    check call("PUT", "/v1/transit/encrypt/nokey", "{}").errs == "permission denied"
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{}", who = "other").status == 403
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{}", who = "nobody").status == 403
  test "context rules":
    let pt = b64encode(@[1'u8, 2, 3])
    let good = b64encode(cast[seq[byte]]("cinim/dek/v1|org-1"))
    check call("PUT", "/v1/transit/encrypt/ctx", $(%*{"plaintext": pt})).errs ==
      "missing context"
    let e =
      call("PUT", "/v1/transit/encrypt/ctx", $(%*{"plaintext": pt, "context": good}))
    check e.status == 200
    let ct = e.data["ciphertext"].getStr
    let org2 = b64encode(cast[seq[byte]]("cinim/dek/v1|org-2"))
    check call(
      "PUT", "/v1/transit/encrypt/ctx", $(%*{"plaintext": pt, "context": org2})
    ).status == 403
    check call(
      "PUT", "/v1/transit/decrypt/ctx", $(%*{"ciphertext": ct, "context": good})
    ).status == 200
    let other = call(
      "PUT",
      "/v1/transit/encrypt/ctx",
      $(%*{"plaintext": pt, "context": b64encode(cast[seq[byte]]("elsewhere"))}),
      who = "other",
    )
    check other.errs == "context not allowed for this key"
    check call(
      "PUT", "/v1/transit/encrypt/bao-seal", $(%*{"plaintext": pt, "context": good})
    ).errs == "this key takes no context"
  test "bad input":
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{}").errs == "missing plaintext"
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{} x").errs ==
      "invalid request body"
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{\"plaintext\": 1}").errs ==
      "invalid request body"
    check call("PUT", "/v1/transit/encrypt/bao-seal", "{\"plaintext\": \"!!\"}").errs ==
      "failed to base64-decode plaintext"
    check call(
      "PUT", "/v1/transit/decrypt/bao-seal", "{\"ciphertext\": \"vault:v1:AAAA\"}"
    ).errs == "invalid ciphertext: cannot be opened with this key"
    check call(
      "PUT", "/v1/transit/decrypt/bao-seal", "{\"ciphertext\": \"vault:v9:AAAA\"}"
    ).status == 400
    check call("DELETE", "/v1/transit/decrypt/bao-seal", "{}").status == 404
    check call("PUT", "/v1/transit/datakey/bao-seal", "{}").status == 404
  test "the key info":
    let r = call("GET", "/v1/transit/keys/bao-seal", "")
    check r.status == 200
    check r.data["token_state"].getStr == "ready"
    check r.data["latest_version"].getInt == 1
    check r.data["keys"]["1"]["fingerprint"].getStr ==
      vec["master"]["fingerprint"].getStr
  test "rate limit":
    # per_minute 3 on the key `limited`
    var throttled = false
    for i in 0 ..< 5:
      let r = call("PUT", "/v1/transit/encrypt/limited", "{}")
      if r.status == 429:
        throttled = true
        check r.errs == "rate limit exceeded"
        check ("X-Hsmgate-Retryable", "true") in r.headers
    check throttled
  test "health and token lookup":
    check parseJson(call("GET", "/v1/sys/health", "").body)["version"].getStr ==
      "v0.0.1-test"
    check call("GET", "/v1/auth/token/lookup-self", "").status == 200
    check call("GET", "/v1/auth/token/lookup-self", "", who = "nobody").status == 403
  test "audit lines":
    let lines = readFile(auditFile).splitLines
    check lines.len > 10
    let first = parseJson(lines[0])
    check first["face"].getStr == "transit"
    check first.hasKey("time") and first.hasKey("result")
    check "plaintext" notin readFile(auditFile)

suite "transit regressions from the conformance suite":
  test "a context longer than 1024 bytes":
    let pt = b64encode(@[1'u8, 2, 3])
    let long = b64encode(cast[seq[byte]]("cinim/dek/v1|org-1" & "x".repeat(1100)))
    check call(
      "PUT", "/v1/transit/encrypt/ctx", $(%*{"plaintext": pt, "context": long})
    ).errs == "context is too long"
  test "a non-ASCII context":
    let pt = b64encode(@[1'u8, 2, 3])
    let ctx = b64encode(cast[seq[byte]]("cinim/dek/v1|org-1é"))
    let e =
      call("PUT", "/v1/transit/encrypt/ctx", $(%*{"plaintext": pt, "context": ctx}))
    check e.status == 200
    check call(
      "PUT",
      "/v1/transit/decrypt/ctx",
      $(%*{"ciphertext": e.data["ciphertext"].getStr, "context": ctx}),
    ).status == 200
