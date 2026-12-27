import ./testlib
import std/[json, unittest, os]
import ../src/nimhsm/[ecies, crypto]

let root = currentSourcePath().parentDir.parentDir
let v = parseFile(root / "testdata/vectors/ecies2.json")
var priv, pub: seq[byte]
doAssert fromHex(v["master"]["private_hex"].getStr, priv)
doAssert fromHex(v["master"]["public_hex"].getStr, pub)

suite "ecies2 vectors":
  test "fingerprint":
    check fingerprint(pub) == v["master"]["fingerprint"].getStr
  test "valid vectors open":
    for c in v["valid"]:
      var plain: seq[byte]
      check openSoft(
        c["wrapped"].getStr, priv, pub, cast[seq[byte]](c["aad"].getStr), plain
      ) == oeNone
      check toHex(plain) == c["plain_hex"].getStr
  test "invalid vectors are refused with the named error":
    for c in v["invalid"]:
      var plain: seq[byte]
      let want = if c["error"].getStr == "wrong_key": oeWrongKey else: oeDamaged
      check openSoft(
        c["wrapped"].getStr, priv, pub, cast[seq[byte]](c["aad"].getStr), plain
      ) == want
  test "seal then open, both suites":
    for s in [ecies2, ecies3, ecies4]:
      let t = seal(s, pub, @[1'u8, 2, 3], cast[seq[byte]]("ctx"))
      var plain: seq[byte]
      check openSoft(t, priv, pub, cast[seq[byte]]("ctx"), plain) == oeNone
      check plain == @[1'u8, 2, 3]
      check openSoft(t, priv, pub, cast[seq[byte]]("other"), plain) == oeDamaged
