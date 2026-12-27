## The token's side. `soft`: private keys in files (tests, development, pilots).
import std/[tables, strutils]
import ./[crypto, ecies, util]

type
  TokenError* = object of CatchableError
  TokenUnavailable* = object of TokenError
    ## could not answer now (locked, removed, busy)

  TokenLocked* = object of TokenUnavailable
  PinRefused* = object of TokenError
    ## the card refused the PIN: the service does not try again

  AlreadyUnlocked* = object of TokenError
    ## the token is logged in; its PIN is not asked again

  NotLockable* = object of TokenError ## a token with no PIN (a soft token)

  Tok* = ref object of RootObj
    name*: string

  SoftToken* = ref object of Tok
    priv: Table[string, seq[byte]]
    pub: Table[string, seq[byte]]

method point*(t: Tok, label: string): seq[byte] {.base.} =
  raise newException(TokenError, "not implemented")

method derive*(t: Tok, label: string, peer: seq[byte]): seq[byte] {.base.} =
  raise newException(TokenError, "not implemented")

method state*(t: Tok): string {.base.} =
  "absent"

method unlock*(t: Tok, pin: seq[byte]) {.base.} =
  raise newException(NotLockable, "this token takes no PIN")

method sign*(t: Tok, label: string, digest: seq[byte]): seq[byte] {.base.} =
  raise newException(TokenError, "not implemented")

proc newSoftToken*(name: string, files: seq[(string, string)]): SoftToken =
  result = SoftToken(name: name)
  for (label, path) in files:
    var text = readSecretFile(path, 4096)
    var b: seq[byte]
    var h = text.strip()
    let okHex = fromHex(h, b)
    wipe(h)
    wipe(text) # the key as text, and the copy that strip made
    if not okHex:
      raise newException(TokenError, path & ": not hexadecimal")
    if b.len != 32:
      (wipe(b); raise newException(TokenError, path & ": a P-256 key is 64 hex digits"))
    if not p256ValidScalar(b):
      (wipe(b); raise newException(TokenError, path & ": not a valid P-256 key"))
    result.priv[label] = b
    result.pub[label] = p256Public(b)
    wipe(b) # the table holds its own copy

method point*(t: SoftToken, label: string): seq[byte] =
  if label notin t.pub:
    raise newException(TokenError, "no key " & label)
  t.pub[label]

method derive*(t: SoftToken, label: string, peer: seq[byte]): seq[byte] =
  if label notin t.priv:
    raise newException(TokenError, "no key " & label)
  let (ok, z) = p256Mul(peer, t.priv[label])
  if not ok:
    raise newException(TokenError, "invalid point")
  @z

method state*(t: SoftToken): string =
  "ready"

method sign*(t: SoftToken, label: string, digest: seq[byte]): seq[byte] =
  if label notin t.priv:
    raise newException(TokenError, "no key " & label)
  if digest.len != 32:
    raise newException(TokenError, "the digest must be 32 bytes")
  ecdsaSignDer(t.priv[label], digest)
