## Verifies a request signed with "AWS4-HMAC-SHA256" (the wire name of the scheme that SDKs of
## cloud key services use). Port of internal/sigv4: scope, date, signed headers, payload hash and
## the signature in constant time. No replay cache (a decision of hsmgate).
import std/[strutils, tables, algorithm, times, options]
import ./[http, crypto, ecies]

const
  sigAlgorithm = "AWS4-HMAC-SHA256"
  terminator = "aws4_request"

type SigError* = enum
  seNone
  seMissing
  seMalformed
  seUnknown
  seSignature
  seExpired
  seScope
  seHeaders
  sePayload

proc errText*(e: SigError): string =
  case e
  of seNone: ""
  of seMissing: "the request is not signed"
  of seMalformed: "the authorization header is malformed"
  of seUnknown: "unknown access key"
  of seSignature: "the signature does not match"
  of seExpired: "the request time is too far from the time of the service"
  of seScope: "the credential scope is not for this service"
  of seHeaders: "a header that must be signed is not"
  of sePayload: "the payload hash does not match the body"

proc bytesOf(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc sha256Hex(s: string): string =
  toHex(sha256(bytesOf(s)))

proc hmacS(key: seq[byte], msg: string): seq[byte] =
  hmac(hkSha256, key, bytesOf(msg))

proc signingKey(secret, date, region, service: string): seq[byte] =
  var k = hmacS(bytesOf("AWS4" & secret), date)
  k = hmacS(k, region)
  k = hmacS(k, service)
  hmacS(k, terminator)

proc uriEncode(s: string): string =
  for c in s:
    if c in {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_', '.', '~'}:
      result.add c
    else:
      result.add '%' & toHex(int(ord(c)), 2)

proc fields(s: string): seq[string] =
  s.splitWhitespace

proc canonicalQuery(q: string): string =
  var parts: seq[string]
  if q.len > 0:
    for kv in q.split('&'):
      if kv == "":
        continue
      let i = kv.find('=')
      let (k, v) =
        if i < 0:
          (kv, "")
        else:
          (kv[0 ..< i], kv[i + 1 .. ^1])
      parts.add uriEncode(k) & "=" & uriEncode(v)
  parts.sort()
  parts.join("&")

proc canonicalRequest(
    r: HttpRequest, names: seq[string], payload: string, err: var SigError
): string =
  for i in 1 ..< names.len:
    if names[i - 1] > names[i]:
      err = seMalformed
      return
  var h = ""
  for n in names:
    var val: string
    if n == "host":
      val = r.header("host")
    else:
      if n notin r.headers:
        err = seHeaders
        return
      val = r.headers[n].fields.join(" ")
    h.add n & ":" & val.fields.join(" ") & "\n"
  let path = if r.rawPath == "": "/" else: r.rawPath
  r.meth & "\n" & path & "\n" & canonicalQuery(r.query) & "\n" & h & "\n" &
    names.join(";") & "\n" & payload

proc parseAmzDate(s: string, t: var Time): bool =
  if s.len != 16 or s[8] != 'T' or s[15] != 'Z':
    return false
  try:
    t = parse(s, "yyyyMMdd'T'HHmmss'Z'", utc()).toTime
    true
  except CatchableError:
    false

proc verify*(
    r: HttpRequest,
    body: string,
    region, service: string,
    secrets: proc(akid: string): Option[string] {.gcsafe.},
    nowUnix: int64,
    akidOut: var string,
    require: seq[string] = @["host", "x-amz-date", "x-amz-target"],
): SigError =
  let auth = r.header("authorization")
  if auth == "":
    return seMissing
  if not auth.startsWith(sigAlgorithm & " "):
    return seMalformed
  var f = initTable[string, string]()
  for part in auth[sigAlgorithm.len + 1 .. ^1].split(','):
    let p = part.strip
    let i = p.find('=')
    if i < 0:
      return seMalformed
    f[p[0 ..< i]] = p[i + 1 .. ^1]
  let cred = f.getOrDefault("Credential")
  let signed = f.getOrDefault("SignedHeaders")
  let sig = f.getOrDefault("Signature")
  if cred == "" or signed == "" or sig == "":
    return seMalformed
  let scope = cred.split('/')
  if scope.len != 5 or scope[4] != terminator:
    return seMalformed
  let (akid, date, reg, svc) = (scope[0], scope[1], scope[2], scope[3])
  if reg != region or svc != service:
    return seScope
  let amzDate = r.header("x-amz-date")
  var t: Time
  if not parseAmzDate(amzDate, t) or date.len != 8 or amzDate[0 ..< 8] != date:
    return seMalformed
  let skew = abs(nowUnix - t.toUnix)
  if skew > 300:
    return seExpired
  let names = signed.split(';')
  for n in require:
    if n notin names:
      return seHeaders
  let sec = secrets(akid)
  if sec.isNone:
    return seUnknown
  akidOut = akid
  let payload = sha256Hex(body)
  let h = r.header("x-amz-content-sha256")
  if h != "" and h.toLowerAscii != payload:
    return sePayload
  var err = seNone
  let canon = canonicalRequest(r, names, payload, err)
  if err != seNone:
    return err
  let toSign =
    sigAlgorithm & "\n" & amzDate & "\n" & date & "/" & reg & "/" & svc & "/" &
    terminator & "\n" & sha256Hex(canon)
  let want = toHex(hmacS(signingKey(sec.get, date, reg, svc), toSign))
  if not ctEqual(bytesOf(want), bytesOf(sig.toLowerAscii)):
    return seSignature
  seNone
