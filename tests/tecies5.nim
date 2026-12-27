import ./testlib
import std/[json, unittest, os, strutils]
import ../src/nimhsm/[ecies, ecies5, crypto]

let root = currentSourcePath().parentDir.parentDir
let v = parseFile(root / "testdata/vectors/ecies5.json")
var p256priv, p256pub, pqSeed, pqPub: seq[byte]
doAssert fromHex(v["master"]["p256_private_hex"].getStr, p256priv)
doAssert fromHex(v["master"]["p256_public_hex"].getStr, p256pub)
doAssert fromHex(v["master"]["pq_seed_hex"].getStr, pqSeed)
doAssert fromHex(v["master"]["pq_public_hex"].getStr, pqPub)
let pq = pqKeyFromSeed(pqSeed)
proc bytesOf(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc softDerive(peer: seq[byte]): seq[byte] {.gcsafe.} =
  {.cast(gcsafe).}:
    let (ok, z) = p256Mul(peer, p256priv)
    doAssert ok
    @z

var asked = 0
proc counting(peer: seq[byte]): seq[byte] {.gcsafe.} =
  {.cast(gcsafe).}:
    inc asked
  softDerive(peer)

suite "ecies5 (HPKE, MLKEM768-P256) against vectors made by Go's crypto/hpke":
  test "the ML-KEM key made from the seed is the one of Go":
    check pq.pk == pqPub
  test "the fingerprint is the SHA-256 of the HPKE public key":
    check fingerprint5(pq.pk, p256pub) == v["master"]["fingerprint"].getStr
  test "the valid texts of Go open":
    for c in v["valid"]:
      var plain: seq[byte]
      check open5(
        c["wrapped"].getStr,
        "",
        pq,
        p256pub,
        bytesOf(c["aad"].getStr),
        softDerive,
        plain,
      ) == oeNone
      check toHex(plain) == c["plain_hex"].getStr
  test "the invalid texts are refused with the named error":
    for c in v["invalid"]:
      var plain: seq[byte]
      let want = if c["error"].getStr == "wrong_key": oeWrongKey else: oeDamaged
      check open5(
        c["wrapped"].getStr,
        "",
        pq,
        p256pub,
        bytesOf(c["aad"].getStr),
        softDerive,
        plain,
      ) == want
  test "a wrong key or a damaged envelope is judged before the token is asked":
    asked = 0
    var plain: seq[byte]
    let w = v["valid"][0]["wrapped"].getStr
    let parts = w.split('.')
    check open5(
      "ecies5." & "ab".repeat(32) & "." & parts[2] & "." & parts[3],
      "",
      pq,
      p256pub,
      @[],
      counting,
      plain,
    ) == oeWrongKey
    check open5(
      "ecies5." & parts[1] & "." & parts[2][0 ..< 100] & "." & parts[3],
      "",
      pq,
      p256pub,
      @[],
      counting,
      plain,
    ) == oeDamaged
    # a point that is not on the curve
    var bad = parts[2]
    bad[2200] = (if bad[2200] == '0': '1' else: '0')
    check open5(
      "ecies5." & parts[1] & "." & bad & "." & parts[3],
      "",
      pq,
      p256pub,
      @[],
      counting,
      plain,
    ) == oeDamaged
    check asked == 0
  test "another ML-KEM secret is wrong key: the fingerprint says so":
    var plain: seq[byte]
    var other = pqSeed
    other[0] = other[0] xor 1
    let k2 = pqKeyFromSeed(other)
    check open5(
      v["valid"][0]["wrapped"].getStr,
      "",
      k2,
      p256pub,
      bytesOf(v["valid"][0]["aad"].getStr),
      softDerive,
      plain,
    ) == oeWrongKey
  test "with the ECDH result alone the body does not open (the second secret is needed)":
    # a key with the right P-256 part and a different ML-KEM seed, but the fingerprint check bypassed: build the text under that fingerprint
    var other = pqSeed
    other[5] = other[5] xor 0x80
    let k2 = pqKeyFromSeed(other)
    var plain: seq[byte]
    let parts = v["valid"][0]["wrapped"].getStr.split('.')
    let fp2 = fingerprint5(k2.pk, p256pub)
    check open5(
      "ecies5." & fp2 & "." & parts[2] & "." & parts[3],
      "",
      k2,
      p256pub,
      bytesOf(v["valid"][0]["aad"].getStr),
      softDerive,
      plain,
    ) == oeDamaged
  test "seal then open, and the texts of two sealings differ":
    let aad = bytesOf("ctx")
    let a = seal5(pq.pk, p256pub, @[1'u8, 2, 3], aad)
    let b = seal5(pq.pk, p256pub, @[1'u8, 2, 3], aad)
    check a != b
    check a.len == len("ecies5.") + 64 + 1 + 2 * encLen + 1 + 2 * (3 + 16)
    var plain: seq[byte]
    check open5(a, "", pq, p256pub, aad, softDerive, plain) == oeNone
    check plain == @[1'u8, 2, 3]
    check open5(a, "", pq, p256pub, bytesOf("other"), softDerive, plain) == oeDamaged
  test "the texts of nim-hsm are written for Go to open (tools/cross-ecies5.py reads this file)":
    var f = %*{
      "format": "ecies5",
      "generator": "nim-hsm tests/tecies5.nim",
      "master": v["master"],
      "valid": [],
      "invalid": [],
    }
    for c in v["valid"]:
      let aad = bytesOf(c["aad"].getStr)
      var plain: seq[byte]
      doAssert fromHex(c["plain_hex"].getStr, plain)
      f["valid"].add %*{
        "name": c["name"],
        "aad": c["aad"],
        "plain_hex": c["plain_hex"],
        "wrapped": seal5(pq.pk, p256pub, plain, aad),
      }
    f["invalid"].add %*{
      "name": "other-aad",
      "aad": "x",
      "wrapped": f["valid"][0]["wrapped"],
      "error": "damaged",
    }
    createDir(root / "build")
    writeFile(root / "build" / "ecies5-nim.json", pretty(f))
