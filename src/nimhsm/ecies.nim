## The sealed format ecies2 / ecies3 (docs/specs/ecies2.md of hsmgate).
import std/[strutils]
import ./crypto

type
  Suite* = enum
    ecies2
    ecies3
    ecies4

  OpenError* = enum
    oeNone
    oeDamaged
    oeWrongKey

const spkiPrefix = [
  0x30'u8, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
  0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]

proc toHex*(b: openArray[byte]): string =
  const d = "0123456789abcdef"
  result = newStringOfCap(b.len * 2)
  for x in b:
    (result.add d[int(x shr 4)]; result.add d[int(x and 15)])

proc fromHex*(s: string, outp: var seq[byte]): bool =
  if s.len mod 2 != 0:
    return false
  outp = newSeq[byte](s.len div 2)
  for i in 0 ..< outp.len:
    let a = s[2 * i]
    let b = s[2 * i + 1]
    proc v(c: char): int =
      if c in '0' .. '9':
        ord(c) - ord('0')
      elif c in 'a' .. 'f':
        ord(c) - ord('a') + 10
      else:
        -1

    if v(a) < 0 or v(b) < 0:
      return false
    outp[i] = byte(v(a) * 16 + v(b))
  true

proc fingerprint*(pub65: openArray[byte]): string =
  var der = @spkiPrefix
  der.add pub65
  toHex(sha256(der))

proc nonceLen*(s: Suite): int =
  (if s == ecies4: 24 else: 12)

proc deriveKey(s: Suite, z: openArray[byte], fp, ephHex: string): seq[byte] =
  let tag = $s
  hkdf(
    if s == ecies3: hkSha512 else: hkSha256,
    z,
    cast[seq[byte]]("hsmgate/" & tag),
    cast[seq[byte]](fp & "|" & ephHex),
    32,
  )

proc seal*(s: Suite, pub65, plain, aad: openArray[byte]): string =
  let e = p256NewScalar()
  let eph = p256Public(e)
  let (ok, z) = p256Mul(pub65, e)
  if not ok:
    raise newException(ValueError, "invalid master public key")
  let fp = fingerprint(pub65)
  let ephHex = toHex(eph)
  let k = deriveKey(s, z, fp, ephHex)
  let nonce = randomBytes(nonceLen(s))
  let ct =
    if s == ecies4:
      xchachaSeal(k, nonce, aad, plain)
    else:
      aesGcmSeal(k, nonce, aad, plain)
  $s & "." & fp & "." & ephHex & "." & toHex(nonce & ct)

proc parse*(
    text: string,
    wantFp: string,
    eph: var seq[byte],
    body: var seq[byte],
    suite: var Suite,
): OpenError =
  let parts = text.split('.')
  if parts.len != 4:
    return oeDamaged
  case parts[0]
  of "ecies2":
    suite = ecies2
  of "ecies3":
    suite = ecies3
  of "ecies4":
    suite = ecies4
  else:
    return oeDamaged
  if parts[1] != wantFp:
    return oeWrongKey
  if not fromHex(parts[2], eph) or eph.len != 65 or eph[0] != 4:
    return oeDamaged
  if not fromHex(parts[3], body) or body.len < nonceLen(suite) + 16:
    return oeDamaged
  oeNone

proc openWithShared*(
    suite: Suite,
    wantFp: string,
    eph, body, z, aad: openArray[byte],
    plain: var seq[byte],
): bool =
  let k = deriveKey(suite, z, wantFp, toHex(eph))
  let nl = nonceLen(suite)
  if suite == ecies4:
    xchachaOpen(
      k, body.toOpenArray(0, nl - 1), aad, body.toOpenArray(nl, body.high), plain
    )
  else:
    aesGcmOpen(
      k, body.toOpenArray(0, nl - 1), aad, body.toOpenArray(nl, body.high), plain
    )

proc openSoft*(
    text: string, priv32, pub65, aad: openArray[byte], plain: var seq[byte]
): OpenError =
  ## Open with a software master key (the token does this ECDH in the real service).
  let fp = fingerprint(pub65)
  var eph, body: seq[byte]
  var suite: Suite
  let r = parse(text, fp, eph, body, suite)
  if r != oeNone:
    return r
  let (ok, z) = p256Mul(eph, priv32)
  if not ok:
    return oeDamaged
  if not openWithShared(suite, fp, eph, body, z, aad, plain):
    return oeDamaged
  oeNone
