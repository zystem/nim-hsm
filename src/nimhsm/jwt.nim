## A JWT signed by a client with RSA (RS256, and PS256 where a face asks for it), the reading of an RSA public key
## from a PEM file, and the table of access tokens a service gives (internal/oauth of hsmgate).
import std/[json, strutils, tables, locks, algorithm, base64, options]
import bearssl/abi/[bearssl_rsa, bearssl_hash, consttypes]
import ./[crypto, ecies]

type
  RsaPub* = ref object
    n*, e*: seq[byte]

  JwtError* = enum
    jeNone
    jeJwt
    jeExpired
    jeAudience
    jeSubject

  SubjectRule* = enum
    subAny
    subOptional
    subIssuer

  Claims* = object
    iss*, sub*: string
    aud*: seq[string]
    iat*, nbf*, exp*: int64

const
  tokenTtl = 600
  maxTokens = 10000
  maxPerIssuer = 100
  maxJwtLife = 24 * 3600
  skew = 300

# ---------------------------------------------------------------- DER and PEM

type Der = object
  b: seq[byte]
  pos: int

proc readTlv(d: var Der, tag: var byte, content: var seq[byte]): bool =
  if d.pos + 2 > d.b.len:
    return false
  tag = d.b[d.pos]
  var l = int(d.b[d.pos + 1])
  var p = d.pos + 2
  if l >= 0x80:
    let n = l and 0x7f
    if n == 0 or n > 3 or p + n > d.b.len:
      return false
    l = 0
    for i in 0 ..< n:
      l = (l shl 8) or int(d.b[p + i])
    p += n
  if p + l > d.b.len:
    return false
  content = d.b[p ..< p + l]
  d.pos = p + l
  true

proc expect(d: var Der, want: byte, content: var seq[byte]): bool =
  var t: byte
  readTlv(d, t, content) and t == want

proc stripZero(b: seq[byte]): seq[byte] =
  var i = 0
  while i < b.len - 1 and b[i] == 0:
    inc i
  b[i .. ^1]

proc rsaFromPkcs1(der: seq[byte]): RsaPub =
  var d = Der(b: der)
  var seqc, nn, ee: seq[byte]
  if not expect(d, 0x30, seqc):
    return nil
  var inner = Der(b: seqc)
  if not expect(inner, 0x02, nn) or not expect(inner, 0x02, ee):
    return nil
  RsaPub(n: stripZero(nn), e: stripZero(ee))

const rsaOid = @[0x2a'u8, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]

proc rsaFromSpki*(der: seq[byte]): RsaPub =
  var d = Der(b: der)
  var seqc, algSeq, oid, bits: seq[byte]
  if not expect(d, 0x30, seqc):
    return nil
  var s = Der(b: seqc)
  if not expect(s, 0x30, algSeq):
    return nil
  var a = Der(b: algSeq)
  if not expect(a, 0x06, oid) or oid != rsaOid:
    return nil
  if not expect(s, 0x03, bits) or bits.len < 2 or bits[0] != 0:
    return nil
  rsaFromPkcs1(bits[1 .. ^1])

proc rsaFromCert(der: seq[byte]): RsaPub =
  var d = Der(b: der)
  var cert, tbs: seq[byte]
  if not expect(d, 0x30, cert):
    return nil
  var c = Der(b: cert)
  if not expect(c, 0x30, tbs):
    return nil
  var t = Der(b: tbs)
  var tag: byte
  var content: seq[byte]
  # [0] version (optional), serial, signature, issuer, validity, subject, then the SubjectPublicKeyInfo
  if t.pos < t.b.len and t.b[t.pos] == 0xA0:
    if not readTlv(t, tag, content):
      return nil
  for i in 0 ..< 5:
    if not readTlv(t, tag, content):
      return nil
  let start = t.pos
  if not readTlv(t, tag, content) or tag != 0x30:
    return nil
  rsaFromSpki(t.b[start ..< t.pos])

const RsaMaxBits* = 4096
  ## BearSSL's own limit (BR_MAX_RSA_SIZE): a longer modulus is refused by every verification, so it is refused at the start

proc rsaBits*(p: RsaPub): int =
  var top = 0
  if p.n.len > 0:
    var x = int(p.n[0])
    while x > 0:
      (inc top; x = x shr 1)
  (p.n.len - 1) * 8 + top

proc readRsaPublic*(path: string): RsaPub =
  ## An RSA public key (PKIX or PKCS#1) or a certificate, of 2048 bits or more; raises with the reason.
  var text = readFile(path)
  if text.len > 16 shl 10:
    raise newException(IOError, "the file is too large")
  let start = text.find("-----BEGIN ")
  if start < 0:
    raise newException(IOError, "the file holds no PEM block")
  let hdrEnd = text.find("-----", start + 11)
  let kind = text[start + 11 ..< hdrEnd]
  let endMark = text.find("-----END ", hdrEnd)
  if endMark < 0:
    raise newException(IOError, "the file holds no PEM block")
  var body = text[hdrEnd + 5 ..< endMark]
  body = body.multiReplace(("\n", ""), ("\r", ""), (" ", ""))
  var der: seq[byte]
  try:
    der = cast[seq[byte]](decode(body))
  except ValueError:
    raise newException(IOError, "the PEM block is not base64")
  var pub: RsaPub
  case kind
  of "PUBLIC KEY":
    pub = rsaFromSpki(der)
  of "RSA PUBLIC KEY":
    pub = rsaFromPkcs1(der)
  of "CERTIFICATE":
    pub = rsaFromCert(der)
  else:
    discard
  if pub == nil or rsaBits(pub) < 2048:
    raise newException(IOError, "an RSA public key of 2048 bits or more is needed")
  if rsaBits(pub) > RsaMaxBits:
    raise newException(
      IOError,
      "an RSA public key of " & $RsaMaxBits &
        " bits or less is needed (the limit of BearSSL's verification)",
    )
  pub

proc pubDer*(p: RsaPub): seq[byte] =
  p.n & p.e # a name of the key for a stamp, not a standard encoding

# ---------------------------------------------------------------- JWT

proc b64url(s: string, outp: var string): bool =
  try:
    var t = s.replace('-', '+').replace('_', '/')
    while t.len mod 4 != 0:
      t.add '='
    outp = decode(t)
    s.len > 0 and '=' notin s
  except ValueError:
    false

proc peekIssuer*(tok: string): Option[string] =
  let parts = tok.split('.')
  if parts.len != 3:
    return none(string)
  var raw: string
  if not b64url(parts[1], raw):
    return none(string)
  try:
    let j = parseJson(raw)
    if j.kind == JObject and j.hasKey("iss") and j["iss"].kind == JString and
        j["iss"].getStr != "":
      return some j["iss"].getStr
  except CatchableError:
    return none(string)
  none(string)

proc rsaVerify*(pub: RsaPub, alg: string, signed: string, sig: seq[byte]): bool =
  if sig.len != pub.n.len:
    return false
  var key = RsaPublicKey(
    n: unsafeAddr pub.n[0],
    nlen: csize_t(pub.n.len),
    e: unsafeAddr pub.e[0],
    elen: csize_t(pub.e.len),
  )
  let h = sha256(cast[seq[byte]](signed))
  if alg == "PS256":
    let v = rsaPssVrfyGetDefault()
    return
      v(
        unsafeAddr sig[0],
        csize_t(sig.len),
        addr sha256Vtable,
        addr sha256Vtable,
        unsafeAddr h[0],
        32,
        addr key,
      ) == 1'u32
  let v = rsaPkcs1VrfyGetDefault()
  var hashOut: array[32, byte]
  if v(
    unsafeAddr sig[0],
    csize_t(sig.len),
    cast[ConstPtrByte](HASH_OID_SHA256.cstring),
    32,
    addr key,
    addr hashOut[0],
  ) != 1'u32:
    return false
  ctEqual(hashOut, h)

proc verifyJwt*(
    tok: string,
    pub: RsaPub,
    nowUnix: int64,
    audiences: seq[string],
    sub: SubjectRule,
    ps256: bool,
    claims: var Claims,
): JwtError =
  ## RS256 (and PS256 when asked, nothing else), within its life, issued no later than now plus the skew, and the
  ## audience and the subject as asked. The time of issue is `iat`, or `nbf` when there is none.
  let parts = tok.split('.')
  if parts.len != 3:
    return jeJwt
  var hdr, payload, sigRaw: string
  if not b64url(parts[0], hdr) or not b64url(parts[2], sigRaw):
    return jeJwt
  var alg = ""
  try:
    let h = parseJson(hdr)
    if h.kind != JObject or not h.hasKey("alg") or h["alg"].kind != JString:
      return jeJwt
    alg = h["alg"].getStr
  except CatchableError:
    return jeJwt
  if alg != "RS256" and not (alg == "PS256" and ps256):
    return jeJwt
  if not rsaVerify(pub, alg, parts[0] & "." & parts[1], cast[seq[byte]](sigRaw)):
    return jeJwt
  if not b64url(parts[1], payload):
    return jeJwt
  var c: Claims
  try:
    let j = parseJson(payload)
    if j.kind != JObject:
      return jeJwt
    proc num(k: string): int64 =
      if j.hasKey(k) and j[k].kind in {JInt, JFloat}:
        (if j[k].kind == JInt: j[k].getInt else: int64(j[k].getFloat))
      else:
        0

    proc str(k: string): string =
      (if j.hasKey(k) and j[k].kind == JString: j[k].getStr
      else: "")

    c = Claims(
      iss: str("iss"),
      sub: str("sub"),
      iat: num("iat"),
      nbf: num("nbf"),
      exp: num("exp"),
    )
    if j.hasKey("aud"):
      if j["aud"].kind == JString:
        c.aud = @[j["aud"].getStr]
      elif j["aud"].kind == JArray:
        for x in j["aud"]:
          if x.kind != JString:
            return jeJwt
          c.aud.add x.getStr
      else:
        return jeJwt
  except CatchableError:
    return jeJwt
  claims = c
  let issued = if c.iat == 0: c.nbf else: c.iat
  if c.exp == 0 or nowUnix >= c.exp + skew:
    return jeExpired
  if c.nbf != 0 and c.nbf > nowUnix + skew:
    return jeJwt
  if issued > nowUnix + skew or c.exp - issued > maxJwtLife or c.exp < issued:
    return jeJwt
  if audiences.len > 0:
    var ok = false
    for a in c.aud:
      if a in audiences:
        ok = true
    if not ok:
      return jeAudience
  case sub
  of subOptional:
    if c.sub != "" and c.sub != c.iss:
      return jeSubject
  of subIssuer:
    if c.sub == "" or c.sub != c.iss:
      return jeSubject
  of subAny:
    discard
  jeNone

proc stampOf*(
    client, issuer: string, material: seq[byte], audiences: seq[string]
): string =
  ## A short name of a credential as it is now; a token given for another one is not good.
  var parts = @["hsmgate/credential/v1", client, issuer, cast[string](material)]
  var set = audiences
  set.sort()
  var last = ""
  for a in set:
    if a != last:
      parts.add a
    last = a
  var all = ""
  for p in parts:
    all.add $p.len & ":" & p
  toHex(sha256(cast[seq[byte]](all)))

# ---------------------------------------------------------------- the table of access tokens

type
  TokenInfo = object
    issuer, stamp: string
    expires: int64

  AccessTokens* = ref object
    lock: Lock
    m: Table[string, TokenInfo]
    q: Table[string, seq[string]] ## per issuer, the tokens in the order they were given
    atClientLimit*, atTableFull*: uint64

proc evicted*(t: AccessTokens): (uint64, uint64) =
  acquire(t.lock)
  result = (t.atClientLimit, t.atTableFull)
  release(t.lock)

proc newAccessTokens*(): AccessTokens =
  result = AccessTokens()
  initLock(result.lock)

proc live(t: AccessTokens, issuer: string, now: int64): int =
  ## drops the expired tokens at the front of the queue of an issuer; the count that is left
  var q = t.q.getOrDefault(issuer)
  while q.len > 0:
    if q[0] in t.m and now < t.m[q[0]].expires:
      break
    t.m.del q[0]
    q.delete(0)
  if q.len == 0:
    t.q.del issuer
  else:
    t.q[issuer] = q
  q.len

proc dropOldest(t: AccessTokens, issuer: string) =
  var q = t.q.getOrDefault(issuer)
  if q.len == 0:
    return
  t.m.del q[0]
  q.delete(0)
  if q.len == 0:
    t.q.del issuer
  else:
    t.q[issuer] = q

proc issue*(t: AccessTokens, issuer, stamp: string, now: int64): (string, int64) =
  acquire(t.lock)
  defer:
    release(t.lock)
  if t.live(issuer, now) >= maxPerIssuer:
    t.dropOldest(issuer)
    inc t.atClientLimit
  if t.m.len >= maxTokens:
    var issuers: seq[string]
    for k in t.q.keys:
      issuers.add k
    for i in issuers:
      discard t.live(i, now)
    if t.m.len >= maxTokens:
      var most = ""
      var n = 0
      for iss, q in t.q:
        if q.len > n or (q.len == n and iss < most):
          (most = iss; n = q.len)
      t.dropOldest(most)
      inc t.atTableFull
  var raw = randomBytes(32)
  let tok =
    "hg." & encode(cast[string](raw), safe = true).strip(chars = {'='}, leading = false)
  let exp = now + tokenTtl
  t.m[tok] = TokenInfo(issuer: issuer, stamp: stamp, expires: exp)
  t.q.mgetOrPut(issuer, @[]).add tok
  (tok, exp)

proc lookup*(t: AccessTokens, tok: string, now: int64): Option[(string, string)] =
  acquire(t.lock)
  defer:
    release(t.lock)
  if tok notin t.m:
    return none((string, string))
  let v = t.m[tok]
  if now >= v.expires:
    t.m.del tok
    return none((string, string))
  some (v.issuer, v.stamp)
