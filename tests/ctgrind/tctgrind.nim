## Constant-time check of the crypto the program uses (TIMECOP / ctgrind): `tctgrind CASE` marks the secret input of
## one operation as undefined for Valgrind (memcheck) and runs the operation. Valgrind then reports any conditional
## jump or memory address that depends on the secret ("Conditional jump or move depends on uninitialised value(s)",
## "Use of uninitialised value"). The program itself does not decide: tools/ctgrind/run.py runs it under Valgrind and
## reads Valgrind's XML. The result of an operation is never branched on here (it is stored and left alone).
##   python3 tools/ctgrind/run.py
##
## `leaky-equal` is a control: an early-exit comparison, which MUST be reported. If it is not, the harness sees nothing.
import std/[os, sequtils]
import ../../src/nimhsm/crypto
import bearssl/abi/bearssl_ec

{.emit: "#include <valgrind/memcheck.h>".}

proc makeUndefined(
  p: pointer, n: csize_t
): int {.importc: "VALGRIND_MAKE_MEM_UNDEFINED", nodecl, discardable.}

var sink {.volatile.}: byte # the results go here, and nowhere else

proc keep(b: openArray[byte]) =
  for x in b:
    sink = sink xor x

proc secret(n: int, seed: byte): seq[byte] =
  ## n defined bytes that are then marked as unknown to Valgrind: they stand for a key
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((i * 131 + int(seed) * 17 + 7) and 0xff)
  if n > 0:
    makeUndefined(addr result[0], csize_t(n))

proc pub(n: int, seed: byte): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((i * 29 + int(seed) * 3 + 1) and 0xff)

proc secretScalar(seed: byte): seq[byte] =
  ## a valid P-256 scalar (defined, so the valid check is not marked), made unknown afterwards
  var s = pub(32, seed)
  s[0] = 0x41 # below the order: the order starts with 0xFFFFFFFF
  makeUndefined(addr s[0], 32)
  s

proc leakyEqual(a, b: openArray[byte]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i] != b[i]:
      return false # stops at the first difference: the time says where it is
  true

type Case = tuple[name: string, run: proc()]

let cases: seq[Case] = @[
  (
    "leaky-equal",
    proc() =
      sink = byte(leakyEqual(secret(32, 1), pub(32, 2))),
  ),
  (
    "ct-equal",
    proc() =
      sink = byte(ctEqual(secret(32, 1), pub(32, 2))),
  ),
  (
    "sha256",
    proc() =
      keep(sha256(secret(100, 3))),
  ),
  (
    "hmac-sha256-key",
    proc() =
      keep(hmac(hkSha256, secret(32, 4), pub(50, 5))),
  ),
  (
    "hmac-sha384-key",
    proc() =
      keep(hmac(hkSha384, secret(48, 4), pub(50, 5))),
  ),
  (
    "hmac-sha512-key",
    proc() =
      keep(hmac(hkSha512, secret(64, 4), pub(50, 5))),
  ),
  (
    "hmac-sha256-message",
    proc() =
      keep(hmac(hkSha256, pub(32, 4), secret(50, 5))),
  ),
  (
    "hkdf-sha256-ikm",
    proc() =
      keep(hkdf(hkSha256, secret(32, 6), pub(16, 7), pub(10, 8), 64)),
  ),
  (
    "hkdf-sha384-ikm",
    proc() =
      keep(hkdf(hkSha384, secret(32, 6), pub(16, 7), pub(10, 8), 64)),
  ),
  (
    "aes-gcm-seal",
    proc() =
      keep(aesGcmSeal(secret(32, 9), pub(12, 10), pub(8, 11), secret(100, 12))),
  ),
  (
    "xchacha20-poly1305-seal",
    proc() =
      keep(xchachaSeal(secret(32, 9), pub(24, 10), pub(8, 11), secret(100, 12))),
  ),
  (
    "p256-public",
    proc() =
      keep(p256Public(secretScalar(13))),
  ),
  (
    "p256-ecdh",
    proc() =
      (
        let peer = p256Public(pub(32, 14).mapIt(it))
        keep(p256Mul(peer, secretScalar(13))[1])
      ),
  ),
  (
    "p256-ecdh-raw",
    proc() =
      var pt: array[65, byte]
      for i, b in p256Public(pub(32, 14)):
        pt[i] = b
      let sc = secretScalar(13)
      let r = ecGetDefault().mul(addr pt[0], 65, unsafeAddr sc[0], 32, EC_secp256r1)
      sink = byte(r and 0xff)
      keep(pt),
  ),
  (
    "ecdsa-sign",
    proc() =
      keep(ecdsaSignDer(secretScalar(15), sha256(pub(20, 16)))),
  ),
  (
    "mlkem-keygen",
    proc() =
      (let (pk, sk) = mlkemKeyFromSeed(secret(64, 17)); keep(pk); keep(sk)),
  ),
  (
    "mlkem-decaps",
    proc() =
      let (pk, sk) = mlkemKeyFromSeed(pub(64, 18))
      let (ct, _) = mlkemEncaps(pk, pub(32, 19))
      var s = sk
      # the secret key is dk (1152 bytes) || ek (1184) || H(ek) (32) || z (32): only dk and z are secret, ek and its hash are public
      makeUndefined(addr s[0], 1152)
      makeUndefined(addr s[2400 - 32], 32)
      keep(mlkemDecaps(s, ct)),
  ),
]

when isMainModule:
  if paramCount() == 1 and paramStr(1) == "list":
    for c in cases:
      echo c.name
    quit 0
  if paramCount() != 1:
    quit "usage: tctgrind CASE | list", 2
  for c in cases:
    if c.name == paramStr(1):
      c.run()
      quit 0
  quit "unknown case " & paramStr(1), 2
