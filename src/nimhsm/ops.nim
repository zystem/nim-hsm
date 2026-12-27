## The operations the key-service faces share (internal/kmsops of hsmgate): judge a request against the policy, then do it
## on the token. A failure is an OpsError; each face puts it into its own words.
import std/[strutils, algorithm]
import ./[config, backend, keyops, policy, gate, ecies, crypto, util, transit]

type
  OpsKind* = enum
    okDenied
    okUsage
    okInvalid
    okBadCiphertext
    okThrottled
    okBusy
    okLocked
    okUnavailable
    okInternal

  OpsError* = object of CatchableError
    kind*: OpsKind
    result*: string
    retry*: bool

  AadMode* = enum
    aadBytes
    aadLines

  Ops* = ref object
    face*: string ## "kmsjson", "kmsgrpc" or "kmsrest"
    g*: Generation
    gate*: Gate

  Meta* = object
    name*, usage*: string
    versions*: int

const maxContext = 1024

proc failed(kind: OpsKind, res, msg: string, retry: bool): ref OpsError =
  var e = newException(OpsError, msg)
  e.kind = kind
  e.result = res
  e.retry = retry
  e

proc tokenErr(e: ref Exception): ref OpsError =
  if e of TokenLocked:
    failed(okLocked, "locked", "the token is locked", true)
  elif e of TokenUnavailable:
    failed(okUnavailable, "unavailable", "the token is not available", true)
  else:
    failed(okInternal, "internal_error", "internal error", true)

proc onFace(o: Ops, k: Key): bool =
  case o.face
  of "kmsjson": k.kmsjson
  of "kmsgrpc": k.kmsgrpc
  of "kmsrest": k.kmsrest
  else: false

proc key*(o: Ops, client, name: string): Key =
  ## A key that does not exist, is not on this face, or is not granted to the client gives the same answer.
  let i = o.g.cfg.findKey(name)
  if i < 0 or not o.onFace(o.g.cfg.keys[i][1]) or not o.g.policy.allowed(client, name):
    raise failed(
      okDenied, "forbidden", "the key does not exist or the client has no right to it",
      false,
    )
  o.g.cfg.keys[i][1]

proc check(o: Ops, client, name, op, usage: string): Key =
  result = o.key(client, name)
  if result.usage != usage:
    raise
      failed(okUsage, "bad_usage", "the key cannot be used for this operation", false)
  case o.g.policy.check(client, name, op)
  of dForbidden:
    raise failed(
      okDenied,
      "forbidden",
      "the client has no right to " & op & " with this key",
      false,
    )
  of dThrottled:
    raise failed(okThrottled, "throttled", "rate limit exceeded", true)
  of dAllow:
    discard

proc version(k: Key, ver: int): int =
  if ver == 0:
    return k.versions.len
  if ver < 1 or ver > k.versions.len:
    raise failed(okInvalid, "bad_version", "the key has no such version", false)
  ver

proc anyLine(ctx: string, ok: proc(l: string): bool): bool =
  for l in ctx.split('\n'):
    if ok(l):
      return true

proc aad(o: Ops, client, name: string, k: Key, raw: string, mode: AadMode): string =
  if k.aad.mode == "fixed":
    if raw.len > 0:
      raise failed(
        okInvalid, "bad_context", "this key takes no additional authenticated data",
        false,
      )
    return k.fixedAad(name)
  if raw.len == 0:
    raise failed(
      okInvalid, "bad_context", "this key needs additional authenticated data", false
    )
  if raw.len > maxContext:
    raise failed(
      okInvalid, "bad_context", "the additional authenticated data is too long", false
    )
  let g = o.g
  if mode == aadLines:
    if not anyLine(
      raw,
      proc(l: string): bool =
        g.policy.contextOk(client, name, l),
    ):
      raise failed(
        okDenied, "forbidden_context", "the client has no right to this context", false
      )
    if not anyLine(
      raw,
      proc(l: string): bool =
        contextAllowed(k, l),
    ):
      raise failed(
        okInvalid, "bad_context", "this context is not allowed for this key", false
      )
    return raw
  if not g.policy.contextOk(client, name, raw):
    raise failed(
      okDenied, "forbidden_context", "the client has no right to this context", false
    )
  if not contextAllowed(k, raw):
    raise failed(
      okInvalid, "bad_context", "this context is not allowed for this key", false
    )
  raw

proc maxOf*(k: Key): int =
  (if k.maxBytes > 0: k.maxBytes else: DefaultMaxBytes)

proc take(o: Ops) =
  if not o.gate.take():
    raise failed(okBusy, "busy", "the service is busy", true)

proc bindAad(name: string, ver: int, aad: string): string =
  "hsmgate/kmsjson/blob/v2\0" & char(name.len) & name & char((ver shr 8) and 255) &
    char(ver and 255) & aad

proc makeBlob*(name: string, ver: int, text: string): seq[byte] =
  var s =
    "HGK2" & char(name.len) & name & char((ver shr 8) and 255) & char(ver and 255) & text
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc parseBlob*(b: seq[byte], name: var string, ver: var int, text: var string): bool =
  if b.len < 4 + 1 + 1 + 2 + 1 or cast[string](b[0 ..< 4]) != "HGK2":
    return false
  let n = int(b[4])
  let rest = b[5 .. ^1]
  if n == 0 or rest.len < n + 2 + 1:
    return false
  name = cast[string](rest[0 ..< n])
  ver = (int(rest[n]) shl 8) or int(rest[n + 1])
  text = cast[string](rest[n + 2 .. ^1])
  if ver < 1:
    return false
  text.contains('.') and text.split('.')[0] in ["ecies2", "ecies3", "ecies4"]

proc seal*(
    o: Ops,
    client, name: string,
    ver0: int,
    plain: seq[byte],
    rawAad: string,
    mode: AadMode,
    faceMax: int,
): (seq[byte], int) =
  let k = o.check(client, name, "encrypt", UsageEncryptDecrypt)
  let ver = version(k, ver0)
  let a = o.aad(client, name, k, rawAad, mode)
  if plain.len > min(faceMax, maxOf(k)):
    raise failed(
      okInvalid, "too_large", "the plaintext is larger than the key takes", false
    )
  o.take()
  defer:
    o.gate.release()
  try:
    let point = pointOf(o.g.tokens, k.versions[ver - 1])
    let suite = (
      case o.g.cfg.sealSuite
      of "ecies3": ecies3
      of "ecies4": ecies4
      else: ecies2
    )
    let text = ecies.seal(suite, point, plain, cast[seq[byte]](bindAad(name, ver, a)))
    (makeBlob(name, ver, text), ver)
  except TokenError:
    raise tokenErr(getCurrentException())

proc open*(
    o: Ops, client, hint: string, blob: seq[byte], rawAad: string, mode: AadMode
): (seq[byte], string, int) =
  var name, text: string
  var ver: int
  if not parseBlob(blob, name, ver, text):
    raise
      failed(okBadCiphertext, "bad_ciphertext", "the ciphertext is not valid", false)
  if hint != "" and hint != name:
    raise failed(okInvalid, "wrong_key", "the ciphertext is not for this key", false)
  let k = o.check(client, name, "decrypt", UsageEncryptDecrypt)
  if ver < 1 or ver > k.versions.len:
    raise failed(
      okBadCiphertext, "bad_ciphertext", "the ciphertext is not valid for this key",
      false,
    )
  let a = o.aad(client, name, k, rawAad, mode)
  o.take()
  defer:
    o.gate.release()
  var plain: seq[byte]
  try:
    case openSealed(o.g.tokens, k.versions[ver - 1], text, bindAad(name, ver, a), plain)
    of ofNone:
      discard
    else:
      raise failed(
        okBadCiphertext, "bad_ciphertext",
        "the ciphertext cannot be opened with this key and context", false,
      )
  except TokenError:
    raise tokenErr(getCurrentException())
  if plain.len > maxOf(k):
    wipe(plain)
    raise failed(
      okBadCiphertext, "too_large", "the data is larger than max_bytes of this key",
      false,
    )
  (plain, name, ver)

proc spki*(point: seq[byte]): seq[byte] =
  @[
    0x30'u8, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ] & point

proc publicKey*(o: Ops, client, name: string, ver0: int): (seq[byte], int) =
  ## the public key (the point and DER SubjectPublicKeyInfo of it come from the caller) of a version of a signing key
  let k = o.key(client, name)
  if k.usage != UsageSignVerify:
    raise failed(okUsage, "bad_usage", "the key has no public key", false)
  if o.g.policy.checkMeta(client, name) != dAllow:
    raise failed(okThrottled, "throttled", "rate limit exceeded", true)
  let ver = version(k, ver0)
  o.take()
  defer:
    o.gate.release()
  try:
    (pointOf(o.g.tokens, k.versions[ver - 1]), ver)
  except TokenError:
    raise tokenErr(getCurrentException())

proc sign*(
    o: Ops, client, name: string, ver0: int, digest: seq[byte]
): (seq[byte], int) =
  let k = o.check(client, name, "sign", UsageSignVerify)
  let ver = version(k, ver0)
  if digest.len != 32:
    raise
      failed(okInvalid, "bad_request", "the digest must be 32 bytes (SHA-256)", false)
  o.take()
  defer:
    o.gate.release()
  try:
    (signOne(o.g.tokens, k.versions[ver - 1], digest), ver)
  except TokenError:
    raise tokenErr(getCurrentException())

proc verifySig*(o: Ops, client, name: string, ver: int, digest, sig: seq[byte]): bool =
  let k = o.check(client, name, "verify", UsageSignVerify)
  if digest.len != 32:
    raise
      failed(okInvalid, "bad_request", "the digest must be 32 bytes (SHA-256)", false)
  var versions: seq[int]
  if ver == 0:
    for v in countdown(k.versions.len, 1):
      versions.add v
  else:
    discard version(k, ver)
    versions = @[ver]
  o.take()
  defer:
    o.gate.release()
  for v in versions:
    try:
      let point = pointOf(o.g.tokens, k.versions[v - 1])
      if ecdsaVerifyDer(point, digest, sig):
        return true
    except TokenError:
      raise tokenErr(getCurrentException())
  false

proc hmacOf(k: Key, key, msg: seq[byte]): seq[byte] =
  hmac(
    (
      case k.macBits
      of 384: hkSha384
      of 512: hkSha512
      else: hkSha256
    ),
    key,
    msg,
  )

proc macKeyOf(o: Ops, k: Key, ver: int): seq[byte] =
  o.take()
  defer:
    o.gate.release()
  try:
    macKey(o.g.tokens, k.versions[ver - 1])
  except TokenError:
    raise tokenErr(getCurrentException())

proc macGenerate*(
    o: Ops, client, name: string, ver0: int, msg: seq[byte]
): (seq[byte], int) =
  let k = o.check(client, name, "generate_mac", UsageMac)
  let ver = version(k, ver0)
  var key = o.macKeyOf(k, ver)
  defer:
    wipe(key)
  (hmacOf(k, key, msg), ver)

proc macVerify*(o: Ops, client, name: string, ver: int, msg, mac: seq[byte]): bool =
  let k = o.check(client, name, "verify_mac", UsageMac)
  var versions: seq[int]
  if ver == 0:
    for v in countdown(k.versions.len, 1):
      versions.add v
  else:
    discard version(k, ver)
    versions = @[ver]
  for v in versions:
    var key = o.macKeyOf(k, v)
    let valid = ctEqual(hmacOf(k, key, msg), mac)
    wipe(key)
    if valid:
      return true
  false

proc random*(o: Ops, client: string, n: int): seq[byte] =
  if o.g.policy.checkList(client) != dAllow:
    raise failed(okThrottled, "throttled", "rate limit exceeded", true)
  randomBytes(n)

proc describe*(o: Ops, client, name: string): Meta =
  let k = o.key(client, name)
  if o.g.policy.checkMeta(client, name) != dAllow:
    raise failed(okThrottled, "throttled", "rate limit exceeded", true)
  Meta(name: name, usage: k.usage, versions: k.versions.len)

proc list*(o: Ops, client: string): seq[string] =
  if o.g.policy.checkList(client) != dAllow:
    raise failed(okThrottled, "throttled", "rate limit exceeded", true)
  for (n, k) in o.g.cfg.keys:
    if o.onFace(k) and o.g.policy.allowed(client, n):
      result.add n
  result.sort()
