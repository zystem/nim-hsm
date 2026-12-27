## Wipe check: after an operation that handled a secret, no copy of the secret is left in the memory of the process.
##
##   twipe list             the names of the cases
##   twipe needles CASE     print "name hex max" for each secret of the case (a separate process, so nothing of it stays in the next one)
##   twipe run CASE         do the case, wipe what the test itself holds, stop itself with SIGSTOP and wait
## tools/wipe/run.py starts `run`, reads the memory of the stopped process (/proc/PID/mem) and counts the needles in it.
## A case is the same code in both modes, so the secrets are the same; in `run` mode nothing is noted or printed.
## `max` is how many copies the program may hold on purpose (a key that a token keeps for its life: 1); the default is 0.
import std/[os, posix, strutils, tables]
import ../../src/nimhsm/[crypto, util, ecies, backend]

var needleMode = false
var leaked: seq[seq[byte]] # the control keeps a copy here, on purpose

proc note(name: string, b: openArray[byte], maxCopies = 0) =
  if not needleMode:
    return
  var h = newStringOfCap(b.len * 2)
  for x in b:
    h.add toHex(int(x), 2).toLowerAscii
  echo name, " ", h, " ", maxCopies

proc det(n: int, seed: int): seq[byte] =
  ## n bytes that are the same in every process and do not look like anything else
  result = newSeq[byte](n)
  var x = uint32(seed) * 2654435761'u32 + 12345'u32
  for i in 0 ..< n:
    x = x * 1664525'u32 + 1013904223'u32
    result[i] = byte(x shr 24)

proc scalar(seed: int): seq[byte] =
  result = det(32, seed)
  result[0] = 0x41 # below the order of P-256

type Case = tuple[name: string, run: proc()]

let cases: seq[Case] = @[
  (
    "control-leak",
    proc() =
      var s = det(32, 1)
      note("secret", s)
      leaked.add @s # a copy that nobody wipes: it MUST be found
      wipe(s),
  ),
  (
    "control-wiped",
    proc() =
      var s = det(32, 2)
      var c = @s
      note("secret", s)
      wipe(s)
      wipe(c),
  ), # both wiped: it must NOT be found
  (
    "hkdf",
    proc() =
      var ikm = det(32, 3)
      var o = hkdf(hkSha256, ikm, det(16, 4), det(10, 5), 48)
      note("ikm", ikm)
      note("output", o)
      wipe(ikm)
      wipe(o),
  ),
  (
    "hmac-key",
    proc() =
      var k = det(32, 6)
      discard hmac(hkSha256, k, det(40, 7))
      note("key", k)
      wipe(k),
  ),
  (
    "aes-gcm-seal",
    proc() =
      var k = det(32, 8)
      var p = det(64, 9)
      discard aesGcmSeal(k, det(12, 10), det(4, 11), p)
      note("key", k)
      note("plain", p)
      wipe(k)
      wipe(p),
  ),
  (
    "aes-gcm-open",
    proc() =
      var k = det(32, 8)
      var p0 = det(64, 9)
      let sealed = aesGcmSeal(k, det(12, 10), det(4, 11), p0)
      wipe(p0)
      var p: seq[byte]
      discard aesGcmOpen(k, det(12, 10), det(4, 11), sealed, p)
      note("key", k)
      note("plain", p)
      wipe(k)
      wipe(p),
  ),
  (
    "xchacha-seal",
    proc() =
      var k = det(32, 12)
      var p = det(64, 13)
      discard xchachaSeal(k, det(24, 14), det(4, 15), p)
      note("key", k)
      note("plain", p)
      wipe(k)
      wipe(p),
  ),
  (
    "xchacha-open",
    proc() =
      var k = det(32, 12)
      var p0 = det(64, 13)
      let sealed = xchachaSeal(k, det(24, 14), det(4, 15), p0)
      wipe(p0)
      var p: seq[byte]
      discard xchachaOpen(k, det(24, 14), det(4, 15), sealed, p)
      note("key", k)
      note("plain", p)
      wipe(k)
      wipe(p),
  ),
  (
    "ecdh",
    proc() =
      var priv = scalar(16)
      let peer = p256Public(scalar(17))
      var r = p256Mul(peer, priv)
      note("private", priv)
      note("shared", r[1])
      wipe(priv)
      burn(addr r[1][0], 32),
  ),
  (
    "ecdsa-sign",
    proc() =
      var priv = scalar(18)
      discard ecdsaSignDer(priv, sha256(det(20, 19)))
      note("private", priv)
      wipe(priv),
  ),
  (
    "mlkem-decaps",
    proc() =
      var seed = det(64, 20)
      var (pk, sk) = mlkemKeyFromSeed(seed)
      let (ct, ss0) = mlkemEncaps(pk, det(32, 21))
      var ss = mlkemDecaps(sk, ct)
      note("seed", seed)
      note("dk", sk.toOpenArray(0, 1151))
      note("shared", ss)
      wipe(seed)
      wipe(sk)
      wipe(ss)
      var s0 = ss0
      wipe(s0),
  ),
  (
    "ecies-open",
    proc() =
      var priv = scalar(22)
      let pub = p256Public(priv)
      var plain = det(48, 23)
      let text = seal(ecies3, pub, plain, det(4, 24))
      var back: seq[byte]
      discard openSoft(text, priv, pub, det(4, 24), back)
      note("private", priv)
      note("plain", plain)
      wipe(priv)
      wipe(plain)
      wipe(back),
  ),
  (
    "soft-token-load",
    proc() =
      ## the key file is written by the `needles` process (TWIPE_DIR is made by tools/wipe/run.py), so that no copy of its text is made by the
      ## process that is scanned
      let path = getEnv("TWIPE_DIR") / "k.hex"
      var key = scalar(25)
      if needleMode:
        var text = toHex(key) & "\n"
        writeFile(path, text)
        setFilePermissions(path, {fpUserRead, fpUserWrite})
        note("hex-text", cast[seq[byte]](@(text.strip())))
      let t = newSoftToken("t", @[("k", path)])
      note("key", key, 1) # the token holds one copy for its life
      wipe(key)
      doAssert t != nil
    ,
  ),
]

when isMainModule:
  if paramCount() == 1 and paramStr(1) == "list":
    for c in cases:
      echo c.name
    quit 0
  if paramCount() != 2:
    quit "usage: twipe list | needles CASE | run CASE", 2
  needleMode = paramStr(1) == "needles"
  if not needleMode and paramStr(1) != "run":
    quit "unknown mode", 2
  for c in cases:
    if c.name == paramStr(2):
      c.run()
      if not needleMode:
        discard kill(getpid(), SIGSTOP) # tools/wipe/run.py reads the memory now
      quit 0
  quit "unknown case", 2
