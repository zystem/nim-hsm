## Wycheproof vectors (https://github.com/C2SP/wycheproof, JSON only) run against the crypto the program really uses.
##
## The vectors are pinned by commit and checked by SHA-256 (tools/wycheproof/vectors.py); the folder is named by
## NIMHSM_WYCHEPROOF. `valid` must succeed, `invalid` must be refused, `acceptable` needs a decision for each flag (the
## table of the file below, with its reason): a flag with no decision is a failure, never a silent pass. A vector that is
## skipped is counted with its reason. The result is JUnit XML (testlib) and build/results/wycheproof-counts.json.
##   python3 tools/wycheproof/run.py
import ../testlib
import std/[json, os, strutils, tables, unittest, algorithm]
import ../../src/nimhsm/[crypto, ecies, ecies5, jwt, kmsjson]

type
  Verdict = enum
    vAccept
    vRefuse
    vSkip
    vFail

  Outcome = tuple[v: Verdict, note: string]
  Decision = tuple[accept: bool, why: string]
  Handler = proc(g, t: JsonNode): Outcome
  Counts = object
    total, validOk, invalidOk, acceptableAccepted, acceptableRefused, skipped, failed:
      int
    skipReasons: Table[string, int]

let dir = getEnv("NIMHSM_WYCHEPROOF")
doAssert dir != "",
  "NIMHSM_WYCHEPROOF must name the folder of the vectors (tools/wycheproof/run.py sets it)"

var allCounts = initOrderedTable[string, Counts]()

proc hx(j: JsonNode, key: string): seq[byte] =
  var b: seq[byte]
  doAssert fromHex(j[key].getStr, b), key & " is not hex"
  b

proc accepted(v: bool): Outcome =
  (if v: (vAccept, "") else: (vRefuse, ""))

proc skip(why: string): Outcome =
  (vSkip, why)

proc fail(why: string): Outcome =
  (vFail, why)

proc runFile(
    label, file: string,
    h: Handler,
    decisions: Table[string, Decision] = initTable[string, Decision](),
) =
  ## label: the name of the test case; file: a vector file of the pinned set
  let doc = parseFile(dir / file)
  var c: Counts
  c.skipReasons = initTable[string, int]()
  var failures: seq[string]
  for g in doc["testGroups"]:
    for t in g["tests"]:
      inc c.total
      let id = file & " tcId " & $t["tcId"].getInt
      var o: Outcome
      try:
        o = h(g, t)
      except CatchableError:
        o = (vRefuse, "")
      let res = t["result"].getStr
      case o.v
      of vSkip:
        inc c.skipped
        c.skipReasons[o.note] = c.skipReasons.getOrDefault(o.note) + 1
      of vFail:
        inc c.failed
        failures.add id & ": " & o.note
      of vAccept, vRefuse:
        case res
        of "valid":
          if o.v == vAccept:
            inc c.validOk
          else:
            (;
              inc c.failed
              failures.add id & ": a valid vector was refused (" & t["comment"].getStr &
                ")"
            )
        of "invalid":
          if o.v == vRefuse:
            inc c.invalidOk
          else:
            (;
              inc c.failed
              failures.add id & ": an invalid vector was accepted (" &
                t["comment"].getStr & ", flags " & $t["flags"] & ")"
            )
        of "acceptable":
          # every flag needs a decision, and the decisions of one vector must agree
          var want = -1
          var missing = ""
          for f in t["flags"]:
            let name = f.getStr
            if name notin decisions:
              missing = name
            else:
              let d = if decisions[name].accept: 1 else: 0
              if want == -1:
                want = d
              elif want != d:
                missing = name & " (decisions of the flags disagree)"
          if missing != "" or t["flags"].len == 0:
            inc c.failed
            failures.add id & ": acceptable, and no decision for the flag " &
              (if missing == "": "(none)" else: missing)
          elif (want == 1) != (o.v == vAccept):
            inc c.failed
            failures.add id & ": acceptable; the decision is " &
              (if want == 1: "accept" else: "refuse") & ", the program did the other (" &
              $t["flags"] & ")"
          elif o.v == vAccept:
            inc c.acceptableAccepted
          else:
            inc c.acceptableRefused
        else:
          inc c.failed
          failures.add id & ": unknown result " & res
  allCounts[label] = c
  test label:
    if failures.len > 0:
      for f in failures[0 ..< min(failures.len, 20)]:
        echo "FAILED ", f
        checkpoint(f)
      fail()
    echo label,
      ": ", c.total, " vectors; valid accepted ", c.validOk, ", invalid refused ",
      c.invalidOk, ", acceptable accepted ", c.acceptableAccepted, " / refused ",
      c.acceptableRefused, ", skipped ", c.skipped, ", failed ", c.failed
    for r, n in c.skipReasons:
      echo "  skipped ", n, ": ", r

# ---------------------------------------------------------------- AEAD

proc aesGcm(g, t: JsonNode): Outcome =
  if g["ivSize"].getInt != 96:
    return
      skip("the program seals with a 96-bit nonce only (the wrapper has no other size)")
  if g["tagSize"].getInt != 128:
    return skip("the tag of the program is 128 bits")
  let key = hx(t, "key")
  let iv = hx(t, "iv")
  let aad = hx(t, "aad")
  let msg = hx(t, "msg")
  let ct = hx(t, "ct")
  let tag = hx(t, "tag")
  var plain: seq[byte]
  let ok = aesGcmOpen(key, iv, aad, ct & tag, plain)
  if ok and plain != msg:
    return fail("opened to other bytes")
  if ok and t["result"].getStr == "valid" and aesGcmSeal(key, iv, aad, msg) != ct & tag:
    return fail("sealed to other bytes")
  accepted(ok)

proc xchacha(g, t: JsonNode): Outcome =
  if g["ivSize"].getInt != 192:
    return skip(
      "XChaCha20 has a 192-bit nonce; the other sizes are tests of the family that the program does not offer"
    )
  let key = hx(t, "key")
  let iv = hx(t, "iv")
  let aad = hx(t, "aad")
  let msg = hx(t, "msg")
  let ct = hx(t, "ct")
  let tag = hx(t, "tag")
  var plain: seq[byte]
  let ok = xchachaOpen(key, iv, aad, ct & tag, plain)
  if ok and plain != msg:
    return fail("opened to other bytes")
  if ok and t["result"].getStr == "valid" and xchachaSeal(key, iv, aad, msg) != ct & tag:
    return fail("sealed to other bytes")
  accepted(ok)

# ---------------------------------------------------------------- HKDF, HMAC

proc hkdfOf(kind: HashKind): Handler =
  result = proc(g, t: JsonNode): Outcome =
    let okm = hkdf(kind, hx(t, "ikm"), hx(t, "salt"), hx(t, "info"), t["size"].getInt)
      # a size that is too large must raise
    if t["result"].getStr == "invalid":
      return (vAccept, "")
    accepted(okm == hx(t, "okm"))

proc hmacOf(kind: HashKind, full: int): Handler =
  result = proc(g, t: JsonNode): Outcome =
    if g["tagSize"].getInt != full:
      return skip("a truncated tag: the program compares the whole tag")
    accepted(ctEqual(hmac(kind, hx(t, "key"), hx(t, "msg")), hx(t, "tag")))

# ---------------------------------------------------------------- ECDH, ECDSA (P-256)

proc scalar32(b: seq[byte]): seq[byte] =
  var s = b
  while s.len > 32 and s[0] == 0:
    s.delete(0)
  while s.len < 32:
    s.insert(0'u8, 0)
  s

proc ecdhAsn(g, t: JsonNode): Outcome =
  var point: seq[byte]
  if peerPoint(hx(t, "public"), point) != "":
    return (vRefuse, "")
  let (ok, z) = p256Mul(point, scalar32(hx(t, "private")))
  accepted(ok and @z == hx(t, "shared"))

proc ecdhPoint(g, t: JsonNode): Outcome =
  let (ok, z) = p256Mul(hx(t, "public"), scalar32(hx(t, "private")))
  accepted(ok and @z == hx(t, "shared"))

proc ecdsaDer(g, t: JsonNode): Outcome =
  var point: seq[byte]
  if peerPoint(hx(g, "publicKeyDer"), point) != "":
    return fail("the key of the group is not taken")
  accepted(ecdsaVerifyDer(point, sha256(hx(t, "msg")), hx(t, "sig")))

proc ecdsaP1363(g, t: JsonNode): Outcome =
  var point: seq[byte]
  if peerPoint(hx(g, "publicKeyDer"), point) != "":
    return fail("the key of the group is not taken")
  let sig = hx(t, "sig")
  if sig.len != 64:
    return
      (vRefuse, "") # what the REST face does with a value that is not r||s of 64 bytes
  accepted(ecdsaVerifyDer(point, sha256(hx(t, "msg")), rawToDer(sig)))

# ---------------------------------------------------------------- RSA (the bearer tokens)

proc rsaOf(alg: string): Handler =
  result = proc(g, t: JsonNode): Outcome =
    let pub = rsaFromSpki(hx(g, "publicKeyDer"))
    if pub == nil:
      return fail("the key of the group is not taken")
    let msg = hx(t, "msg")
    let ok = rsaVerify(pub, alg, cast[string](msg), hx(t, "sig"))
    if rsaBits(pub) > RsaMaxBits:
      # BearSSL's limit: the program refuses the key when it reads it, and the verification refuses it too
      if ok:
        return fail("a key of " & $rsaBits(pub) & " bits was used")
      return skip(
        "an RSA key above " & $RsaMaxBits &
          " bits is refused by the program (BearSSL's limit); the verification refuses it as well"
      )
    accepted(ok)

proc flagsOf(t: JsonNode): seq[string] =
  for f in t["flags"]:
    result.add f.getStr

# a signature made with another hash than the one the program offers must be refused (an algorithm that is not offered is told, with the count, as skipped)
proc rsaOtherHash(alg: string): Handler =
  result = proc(g, t: JsonNode): Outcome =
    let pub = rsaFromSpki(hx(g, "publicKeyDer"))
    if pub == nil:
      return fail("the key of the group is not taken")
    if rsaVerify(pub, alg, cast[string](hx(t, "msg")), hx(t, "sig")):
      # the vectors of the flag WrongHash are signatures of the SHA-256 digest of the message (the hash of the file is not): taking those as SHA-256 is right
      if "WrongHash" in flagsOf(t):
        return skip(
          "a vector whose signature is made with SHA-256 (the flag WrongHash names the hash of the file): taken as " &
            alg & ", as it must be"
        )
      return fail("a signature made with " & g["sha"].getStr & " was taken as " & alg)
    skip(
      "the program verifies " & alg &
        " only (SHA-256); this signature was refused, as it must be"
    )

proc ecdsaOtherHash(isDer: bool): Handler =
  result = proc(g, t: JsonNode): Outcome =
    var point: seq[byte]
    if peerPoint(hx(g, "publicKeyDer"), point) != "":
      return fail("the key of the group is not taken")
    var sig = hx(t, "sig")
    if not isDer:
      if sig.len != 64:
        return skip(
          "the program offers ECDSA_SHA_256 only; a value that is not r||s of 64 bytes is refused"
        )
      sig = rawToDer(sig)
    if ecdsaVerifyDer(point, sha256(hx(t, "msg")), sig):
      return
        fail("a signature made with " & g["sha"].getStr & " was taken as ECDSA_SHA_256")
    skip(
      "the program offers ECDSA_SHA_256 only (a digest of 32 bytes); this signature was refused, as it must be"
    )

# ---------------------------------------------------------------- ML-KEM-768

proc mlkemDecapsCase(g, t: JsonNode): Outcome =
  let (ek, sk) =
    mlkemKeyFromSeed(hx(t, "seed")) # a seed of another length is refused (an exception)
  if ek != hx(t, "ek"):
    return fail("the key made from the seed is not the vector's")
  let c = hx(t, "c")
  accepted(mlkemDecaps(sk, c) == hx(t, "K"))

proc mlkemEncapsCase(g, t: JsonNode): Outcome =
  let ek = hx(t, "ek")
  if not mlkemCheckPublic(ek):
    return (vRefuse, "")
  let (ct, ss) = mlkemEncaps(ek, hx(t, "m"))
  accepted(ct == hx(t, "c") and ss == hx(t, "K"))

proc mlkemKeygen(g, t: JsonNode): Outcome =
  let (ek, sk) = mlkemKeyFromSeed(hx(t, "seed"))
  accepted(ek == hx(t, "ek") and sk == hx(t, "dk"))

proc mlkemSemi(g, t: JsonNode): Outcome =
  accepted(mlkemDecaps(hx(t, "dk"), hx(t, "c")) == hx(t, "K"))

# ---------------------------------------------------------------- HPKE with the ML-KEM-768 KEM (the key schedule and the ML-KEM of `ecies5`)
## The vectors are of RFC 9180 base mode with the KEM id 0x0041 (ML-KEM-768 alone) and HKDF-SHA256. The program's own suite is the hybrid KEM 0x0050 with AES-256-GCM, for which
## there are no vectors: what runs here is the code they share (`hpkeKeySchedule`, the ML-KEM wrappers, AES-GCM), not the combiner of the hybrid KEM.

proc hpkeAead(g: JsonNode): (bool, int) =
  ## (is it one the program has, the key length): AES-128-GCM (id 1) and AES-256-GCM (id 2) yes; ChaCha20-Poly1305 (id 3) no, the program has XChaCha20-Poly1305
  case g["aeadId"].getInt
  of 1:
    (true, 16)
  of 2:
    (true, 32)
  else:
    (false, 0)

proc hpkeDecrypt(g, t: JsonNode): Outcome =
  let (known, keyLen) = hpkeAead(g)
  if not known:
    return skip(
      "ChaCha20-Poly1305 with a 12-byte nonce: the program has XChaCha20-Poly1305 only"
    )
  let (ek, sk) = mlkemKeyFromSeed(hx(t, "skRm"))
  if ek != hx(t, "pkRm"):
    return fail("the key made from the seed is not the vector's")
  let enc = hx(t, "enc")
  if enc.len != MlkemCtLen:
    return (vRefuse, "") # SetupBaseR refuses an encapsulation of another length
  let ss = mlkemDecaps(sk, enc)
  let (key, nonce) = hpkeKeySchedule(
    ss, hx(t, "info"), uint16(g["kemId"].getInt), uint16(g["aeadId"].getInt), keyLen
  )
  var plain: seq[byte]
  if not aesGcmOpen(key, nonce, hx(t, "aad"), hx(t, "ct"), plain):
    return (vRefuse, "")
  if t.hasKey("pt") and plain != hx(t, "pt"):
    return fail("opened to another plaintext")
  (vAccept, "")

proc hpkeEncap(g, t: JsonNode): Outcome =
  let (known, keyLen) = hpkeAead(g)
  if not known:
    return skip(
      "ChaCha20-Poly1305 with a 12-byte nonce: the program has XChaCha20-Poly1305 only"
    )
  let pk = hx(t, "pkRm")
  if not mlkemCheckPublic(pk):
    return
      (vRefuse, "") # a key that is the wrong length or has a coefficient not below q
  let (enc, ss) = mlkemEncaps(pk, hx(t, "ikmE"))
  let (key, nonce) = hpkeKeySchedule(
    ss, hx(t, "info"), uint16(g["kemId"].getInt), uint16(g["aeadId"].getInt), keyLen
  )
  let ct = aesGcmSeal(key, nonce, hx(t, "aad"), hx(t, "pt"))
  if enc != hx(t, "enc"):
    return fail("the encapsulation is not the vector's")
  if ct != hx(t, "ct"):
    return fail("the sealed text is not the vector's")
  (vAccept, "")

proc hpkeSequence(g, t: JsonNode): Outcome =
  skip(
    "the program seals one message for each encapsulation (sequence number 0), so it has no sequence logic to test; the first message of a sequence is the single-shot case above"
  )

# ---------------------------------------------------------------- decisions of the `acceptable` vectors

let strictEncoding: Table[string, Decision] = block:
  var d = initTable[string, Decision]()
  for f in [
    "CompressedPoint", "CompressedPublic", "UnusedParam", "ModifiedCofactor",
    "NoCofactor", "NegativeCofactor", "LargeCofactor", "UnnamedCurve", "WeakPublicKey",
    "InvalidAsn", "InvalidEncoding", "WrongCurve", "WrongOrder", "ModifiedGroup",
    "ModifiedGenerator", "ModifiedPrime", "ModifiedCurveParameter",
    "ModifiedPublicPoint", "InvalidCompressedPublic", "InvalidPublic",
    "EdgeCaseEphemeralKey", "EdgeCaseSharedSecret", "EdgeCaseDoubling", "AdditionChain",
    "CVE-2017-8932", "Normal", "InvalidCurveAttack",
  ]:
    d[f] = (
      false,
      "the program takes only the DER SubjectPublicKeyInfo of an uncompressed P-256 point with the named curve (and a raw uncompressed point): any other encoding is refused",
    )
  d

let hpkeDecisions: Table[string, Decision] = {
  "LongInfo": (
    true,
    "info of 1024 bytes: HKDF has no limit that this length reaches, and the program does not impose one",
  )
}.toTable

let rsaDecisions: Table[string, Decision] = {
  "MissingNull": (
    true,
    "BearSSL takes a DigestInfo with no NULL parameter: the padding and the hash are still checked in full, so nothing can be forged; the other form (with NULL) is the one it checks first",
  )
}.toTable

# ---------------------------------------------------------------- the run

runFile("aes-gcm", "aes_gcm_test.json", aesGcm)
runFile("xchacha20-poly1305", "xchacha20_poly1305_test.json", xchacha)
runFile("hkdf-sha256", "hkdf_sha256_test.json", hkdfOf(hkSha256))
runFile("hkdf-sha384", "hkdf_sha384_test.json", hkdfOf(hkSha384))
runFile("hkdf-sha512", "hkdf_sha512_test.json", hkdfOf(hkSha512))
runFile("hmac-sha256", "hmac_sha256_test.json", hmacOf(hkSha256, 256))
runFile("hmac-sha384", "hmac_sha384_test.json", hmacOf(hkSha384, 384))
runFile("hmac-sha512", "hmac_sha512_test.json", hmacOf(hkSha512, 512))
runFile("ecdh-p256-spki", "ecdh_secp256r1_test.json", ecdhAsn, strictEncoding)
runFile(
  "ecdh-p256-point", "ecdh_secp256r1_ecpoint_test.json", ecdhPoint, strictEncoding
)
runFile("ecdsa-p256-sha256-der", "ecdsa_secp256r1_sha256_test.json", ecdsaDer)
runFile("ecdsa-p256-sha256-p1363", "ecdsa_secp256r1_sha256_p1363_test.json", ecdsaP1363)
runFile(
  "rsa-pkcs1-2048-sha256",
  "rsa_signature_2048_sha256_test.json",
  rsaOf("RS256"),
  rsaDecisions,
)
runFile("rsa-pss-2048-sha256", "rsa_pss_2048_sha256_mgf1_32_test.json", rsaOf("PS256"))
runFile(
  "rsa-pkcs1-3072-sha256",
  "rsa_signature_3072_sha256_test.json",
  rsaOf("RS256"),
  rsaDecisions,
)
runFile(
  "rsa-pkcs1-4096-sha256",
  "rsa_signature_4096_sha256_test.json",
  rsaOf("RS256"),
  rsaDecisions,
)
runFile(
  "rsa-pkcs1-8192-sha256",
  "rsa_signature_8192_sha256_test.json",
  rsaOf("RS256"),
  rsaDecisions,
)
runFile("rsa-pss-3072-sha256", "rsa_pss_3072_sha256_mgf1_32_test.json", rsaOf("PS256"))
runFile("rsa-pss-4096-sha256", "rsa_pss_4096_sha256_mgf1_32_test.json", rsaOf("PS256"))
for (label, file) in [
  ("rsa-pkcs1-2048-sha384", "rsa_signature_2048_sha384_test.json"),
  ("rsa-pkcs1-2048-sha512", "rsa_signature_2048_sha512_test.json"),
  ("rsa-pkcs1-3072-sha384", "rsa_signature_3072_sha384_test.json"),
  ("rsa-pkcs1-3072-sha512", "rsa_signature_3072_sha512_test.json"),
  ("rsa-pkcs1-4096-sha384", "rsa_signature_4096_sha384_test.json"),
  ("rsa-pkcs1-4096-sha512", "rsa_signature_4096_sha512_test.json"),
]:
  runFile(label & "-refused", file, rsaOtherHash("RS256"))
for (label, file) in [
  ("rsa-pss-2048-sha384", "rsa_pss_2048_sha384_mgf1_48_test.json"),
  ("rsa-pss-4096-sha384", "rsa_pss_4096_sha384_mgf1_48_test.json"),
  ("rsa-pss-4096-sha512-32", "rsa_pss_4096_sha512_mgf1_32_test.json"),
  ("rsa-pss-4096-sha512-64", "rsa_pss_4096_sha512_mgf1_64_test.json"),
]:
  runFile(label & "-refused", file, rsaOtherHash("PS256"))
runFile(
  "ecdsa-p256-sha512-der-refused",
  "ecdsa_secp256r1_sha512_test.json",
  ecdsaOtherHash(true),
)
runFile(
  "ecdsa-p256-sha512-p1363-refused",
  "ecdsa_secp256r1_sha512_p1363_test.json",
  ecdsaOtherHash(false),
)
runFile(
  "hpke-mlkem768-decrypt", "hpke_mlkem768_decrypt_test.json", hpkeDecrypt, hpkeDecisions
)
runFile("hpke-mlkem768-encap", "hpke_mlkem768_encap_test.json", hpkeEncap)
runFile("hpke-mlkem768-sequence", "hpke_mlkem768_sequence_test.json", hpkeSequence)
runFile("mlkem768-decaps", "mlkem_768_test.json", mlkemDecapsCase)
runFile("mlkem768-encaps", "mlkem_768_encaps_test.json", mlkemEncapsCase)
runFile("mlkem768-keygen", "mlkem_768_keygen_seed_test.json", mlkemKeygen)
runFile(
  "mlkem768-semi-expanded-decaps", "mlkem_768_semi_expanded_decaps_test.json", mlkemSemi
)

block:
  var o = newJObject()
  for label, c in allCounts:
    var sk = newJObject()
    for r, n in c.skipReasons:
      sk[r] = %n
    o[label] = %*{
      "total": c.total,
      "valid_accepted": c.validOk,
      "invalid_refused": c.invalidOk,
      "acceptable_accepted": c.acceptableAccepted,
      "acceptable_refused": c.acceptableRefused,
      "skipped": c.skipped,
      "failed": c.failed,
      "skipped_reasons": sk,
    }
  createDir(getEnv("NIMHSM_RESULTS", getCurrentDir() / "build" / "results"))
  writeFile(
    getEnv("NIMHSM_RESULTS", getCurrentDir() / "build" / "results") /
      "wycheproof-counts.json",
    pretty(o) & "\n",
  )
