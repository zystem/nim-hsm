## What the faces share about a key version: which holder answers, the pinned fingerprint, the ECDH.
## A holder is tried after another only when the earlier one could not answer, never when it refused.
import std/[tables, strutils]
import ./[config, backend, ecies, crypto, util]

type Tokens* = Table[string, Tok]

proc pinned(v: Version, point: seq[byte]) =
  if v.fingerprint != "" and v.fingerprint.toLowerAscii != fingerprint(point):
    raise newException(
      TokenUnavailable, "token unavailable: the holder's key is not the pinned one"
    )

proc pointOf*(toks: Tokens, v: Version): seq[byte] =
  var last: ref Exception
  for h in v.holders:
    try:
      let pt = toks[h.token].point(h.label)
      pinned(v, pt)
      return pt
    except TokenError as e:
      last = e
  if last != nil:
    raise last
  raise newException(TokenUnavailable, "token unavailable")

type OpenFail* = enum
  ofNone
  ofDamaged
  ofWrongKey

proc openSealed*(
    toks: Tokens, v: Version, text: string, aad: string, plain: var seq[byte]
): OpenFail =
  ## Opens an ecies text sealed to a version. Raises TokenUnavailable/TokenLocked when no holder can answer.
  var last: ref Exception
  for h in v.holders:
    let tok = toks[h.token]
    try:
      let point = tok.point(h.label)
      pinned(v, point)
      let fp = fingerprint(point)
      var eph, body: seq[byte]
      var suite: Suite
      let r = parse(text, fp, eph, body, suite)
      if r == oeDamaged:
        return ofDamaged
      if r == oeWrongKey:
        return ofWrongKey
      # an invalid point must never reach the ECDH of a token
      if not p256ValidPoint(eph):
        return ofDamaged
      let z = tok.derive(h.label, eph)
      if openWithShared(suite, fp, eph, body, z, cast[seq[byte]](aad), plain):
        return ofNone
      return ofDamaged
    except TokenUnavailable as e:
      last = e
    except TokenError:
      raise
  if last != nil:
    raise last
  raise newException(TokenUnavailable, "token unavailable")

proc deriveOne*(toks: Tokens, v: Version, peer: seq[byte]): seq[byte] =
  ## ECDH of the private key of a version with a peer point: the holders in order, the next only when one could not answer.
  var last: ref Exception
  for h in v.holders:
    try:
      let tok = toks[h.token]
      pinned(v, tok.point(h.label))
      return tok.derive(h.label, peer)
    except TokenUnavailable as e:
      last = e
  if last != nil:
    raise last
  raise newException(TokenUnavailable, "token unavailable")

proc signOne*(toks: Tokens, v: Version, digest: seq[byte]): seq[byte] =
  var last: ref Exception
  for h in v.holders:
    try:
      let tok = toks[h.token]
      pinned(v, tok.point(h.label))
      return tok.sign(h.label, digest)
    except TokenUnavailable as e:
      last = e
  if last != nil:
    raise last
  raise newException(TokenUnavailable, "token unavailable")

const macLabel = "hsmgate/mac/v1"
## The fixed point P of the MAC key (hsmgate internal/keyops/mac.go: the first x = SHA-256(label/point || counter) on the curve with an even y).
const macPointHex =
  "04e47aa3b3cca6ed6e2441921fb7fb84b8766bbfe353a28c0e7b84b656d310daa73ceee4772792e7bfb4607b3d6b52bb26413f83613cc2429b69d8f535aeb08e22"

proc macPoint*(): seq[byte] =
  doAssert fromHex(macPointHex, result)

proc macKey*(toks: Tokens, v: Version): seq[byte] =
  ## The MAC key of a key version: HKDF-SHA256(ECDH(private key, P), salt "hsmgate/mac/v1", info "mac|" + fingerprint), one ECDH on the token.
  let point = pointOf(toks, v)
  var z = deriveOne(toks, v, macPoint())
  defer:
    wipe(z)
  hkdf(
    hkSha256,
    z,
    cast[seq[byte]](macLabel),
    cast[seq[byte]]("mac|" & fingerprint(point)),
    32,
  )
