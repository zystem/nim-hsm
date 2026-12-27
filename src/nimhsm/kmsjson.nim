## The KMS-JSON face (docs/specs/kms-json.md): a subset of the JSON API of cloud key services,
## `POST /` with `X-Amz-Target: TrentService.<Operation>`, signed with SigV4 inside mutual TLS.
## Done here: GetPublicKey, DescribeKey, ListKeys, ListAliases, DeriveSharedSecret (key_agreement).
## Not yet: the usages encrypt_decrypt, sign_verify and generate_verify_mac, GenerateRandom.
import std/[json, tables, strutils, algorithm, options, times, parseutils]
import
  ./[
    config, backend, keyops, policy, audit, gate, ecies, crypto, http, b64, util, creds,
    transit, sigv4,
  ]

const
  faceName = "kmsjson"
  targetStart = "TrentService."
  contentType = "application/x-amz-json-1.1"
  maxBody = 64 shl 10
  keySpec = "ECC_NIST_P256"
  account = "000000000000"
  usageErrText = "the key cannot be used for this operation"

let created = getTime().toUnix

proc isKmsJson*(r: HttpRequest): bool =
  r.meth == "POST" and r.header("x-amz-target").startsWith(targetStart)

proc goJson*(n: JsonNode): string =
  ## Compact JSON with the keys of an object in sorted order, strings as Go writes them.
  case n.kind
  of JObject:
    var keys: seq[string]
    for k in n.keys:
      keys.add k
    keys.sort()
    result = "{"
    for i, k in keys:
      if i > 0:
        result.add ","
      result.add goJsonString(k) & ":" & goJson(n[k])
    result.add "}"
  of JArray:
    result = "["
    for i, x in n.elems:
      if i > 0:
        result.add ","
      result.add goJson(x)
    result.add "]"
  of JString:
    result = goJsonString(n.getStr)
  of JNull:
    result = "null"
  else:
    result = $n

proc reply(status: int, n: JsonNode): HttpResponse =
  HttpResponse(
    status: status, headers: @[("Content-Type", contentType)], body: goJson(n)
  )

proc fail(status: int, typ, msg: string, retry: bool): HttpResponse =
  result = reply(status, %*{"__type": typ, "message": msg})
  result.addHeader("x-amzn-ErrorType", typ)
  result.addHeader("X-Hsmgate-Retryable", $retry)

proc knownOp(op: string): bool =
  op in [
    "GetPublicKey", "DescribeKey", "ListKeys", "ListAliases", "DeriveSharedSecret",
    "Encrypt", "Decrypt", "ReEncrypt", "GenerateDataKey",
    "GenerateDataKeyWithoutPlaintext", "GenerateRandom", "Sign", "Verify",
    "GenerateMac", "VerifyMac",
  ]

proc safeArnPart(s: string, max: int): bool =
  if s.len > max:
    return false
  for c in s:
    if not (c in {'a' .. 'z', '0' .. '9', '-'}):
      return false
  true

proc arn(g: Generation, name: string): string =
  "arn:hsmgate:kms:" & g.cfg.kmsjsonRegion & ":" & account & ":key/" & name

proc arnFor(g: Generation, given, name: string): string =
  ## A client that names the key with a full identifier gets that very identifier back.
  if given.len <= 200 and given.startsWith("arn:") and given.endsWith(":key/" & name):
    let p = given[0 ..< given.len - (":key/" & name).len].split(':')
    if p.len == 5 and p[2] == "kms" and safeArnPart(p[1], 32) and safeArnPart(p[3], 32) and
        safeArnPart(p[4], 12):
      return given
  arn(g, name)

proc resolve(g: Generation, id: string, name: var string, version: var int): bool =
  var s = id
  if s.startsWith("arn:"):
    var i = s.rfind(":key/")
    if i >= 0:
      s = s[i + 5 .. ^1]
    else:
      i = s.rfind(":alias/")
      if i >= 0:
        s = s[i + 7 .. ^1]
      else:
        return false
  if s.startsWith("alias/"):
    s = s[6 .. ^1]
  version = 0
  let at = s.rfind('@')
  if at >= 0:
    var n: int
    let tail = s[at + 1 .. ^1]
    if tail.len == 0 or tail.len > 9 or parseInt(tail, n) != tail.len or n < 1 or
        n > MaxVersions:
      return false
    version = n
    s = s[0 ..< at]
  let ki = g.cfg.findKey(s)
  if ki < 0:
    return false
  let k = g.cfg.keys[ki][1]
  if not k.kmsjson or version > k.versions.len:
    return false
  name = s
  true

proc spki(point: seq[byte]): seq[byte] =
  @[
    0x30'u8, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ] & point

proc peerPoint*(der: seq[byte], point: var seq[byte]): string =
  ## "" when the DER is a SubjectPublicKeyInfo of a point of P-256; else the reason (the words of hsmgate).
  let pre = spki(@[])
  if der.len == pre.len + 65 and der[0 ..< pre.len] == pre:
    point = der[pre.len .. ^1]
    if point[0] == 4 and p256ValidPoint(point):
      return ""
    return
      "PublicKey is not a DER SubjectPublicKeyInfo"
        # a point off the curve does not parse
  # a well-formed key of another curve or type: say so; anything else is not a SubjectPublicKeyInfo
  let oid = @[0x2a'u8, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
  var i = 0
  var hasOid = false
  while i + oid.len <= der.len:
    if der[i ..< i + oid.len] == oid:
      (hasOid = true; break )
    inc i
  if der.len > 20 and der[0] == 0x30 and hasOid:
    return "PublicKey must be a P-256 key"
  "PublicKey is not a DER SubjectPublicKeyInfo"

proc metadata(g: Generation, name: string, ver: int, k: Key): JsonNode =
  result = %*{
    "KeyId": name,
    "Arn": arn(g, name),
    "CreationDate": created,
    "Enabled": true,
    "Description": "key " & name & " of the key service",
    "KeyState": "Enabled",
    "KeyManager": "CUSTOMER",
    "MultiRegion": false,
    "HsmgateVersion": ver,
    "HsmgateLatestVersion": k.versions.len,
  }
  case k.usage
  of UsageMac:
    let spec = "HMAC_" & $k.macBits
    result["KeyUsage"] = %"GENERATE_VERIFY_MAC"
    result["KeySpec"] = %spec
    result["CustomerMasterKeySpec"] = %spec
    result["MacAlgorithms"] = %*["HMAC_SHA_" & $k.macBits]
  of UsageSignVerify:
    result["KeyUsage"] = %"SIGN_VERIFY"
    result["KeySpec"] = %keySpec
    result["CustomerMasterKeySpec"] = %keySpec
    result["SigningAlgorithms"] = %*["ECDSA_SHA_256"]
  of UsageEncryptDecrypt:
    result["KeyUsage"] = %"ENCRYPT_DECRYPT"
    result["KeySpec"] = %"SYMMETRIC_DEFAULT"
    result["CustomerMasterKeySpec"] = %"SYMMETRIC_DEFAULT"
    result["EncryptionAlgorithms"] = %*["SYMMETRIC_DEFAULT"]
  else:
    result["KeyUsage"] = %"KEY_AGREEMENT"
    result["KeySpec"] = %keySpec
    result["CustomerMasterKeySpec"] = %keySpec
    result["KeyAgreementAlgorithms"] = %*["ECDH"]

# ---------------------------------------------------------------- sealing, signing, MAC (crypto.go)

const
  algName = "SYMMETRIC_DEFAULT"
  maxPlaintext = 4096
  maxRandom = 1024
  maxContext = 1024
  maxMessage = 4096
  usageErrText2 = "the key cannot be used for this operation"
  blobMagic = "HGK2"

type
  Refuse = object of CatchableError
    status: int
    typ, res: string
    retry: bool
    retryAfter: string

  Ctx = ref object
    f: Face
    g: Generation
    client: string
    ev: Event

  CReq = object
    keyId, encAlg, keySpec, srcKeyId, dstKeyId, srcAlg, dstAlg, customStore, msgType,
      sigAlg, macAlg: string
    plaintext, blob, message, mac, signature: seq[byte]
    ctx, srcCtx, dstCtx: Table[string, string]
    dryRun: bool
    numberOfBytes: Option[int]

proc refuseErr(
    status: int, typ, msg, res: string, retry: bool, retryAfter = ""
): ref Refuse =
  result = newException(Refuse, msg)
  result.status = status
  result.typ = typ
  result.res = res
  result.retry = retry
  result.retryAfter = retryAfter

proc serErr(): ref Refuse =
  refuseErr(
    400, "SerializationException", "the request is not valid JSON", "bad_request", false
  )

proc field(o: JsonNode, name: string): Option[JsonNode] =
  if o.hasKey(name):
    return some o[name]
  for k, v in o.pairs:
    if cmpIgnoreCase(k, name) == 0:
      return some v

proc fStr(o: JsonNode, name: string): string =
  let f = field(o, name)
  if f.isNone or f.get.kind == JNull:
    return ""
  if f.get.kind != JString:
    raise serErr()
  f.get.getStr

proc fBool(o: JsonNode, name: string): bool =
  let f = field(o, name)
  if f.isNone or f.get.kind == JNull:
    return false
  if f.get.kind != JBool:
    raise serErr()
  f.get.getBool

proc fBytes(o: JsonNode, name: string): seq[byte] =
  let f = field(o, name)
  if f.isNone or f.get.kind == JNull:
    return @[]
  if f.get.kind != JString:
    raise serErr()
  if not b64decode(f.get.getStr, result):
    raise serErr()

proc fMap(o: JsonNode, name: string): Table[string, string] =
  let f = field(o, name)
  if f.isNone or f.get.kind == JNull:
    return
  if f.get.kind != JObject:
    raise serErr()
  for k, v in f.get.pairs:
    if v.kind == JNull:
      result[k] = ""
    elif v.kind != JString:
      raise serErr()
    else:
      result[k] = v.getStr

proc fInt(o: JsonNode, name: string): Option[int] =
  let f = field(o, name)
  if f.isNone or f.get.kind == JNull:
    return none(int)
  if f.get.kind != JInt:
    raise serErr()
  some f.get.getInt

proc readCReq(o: JsonNode): CReq =
  result.keyId = fStr(o, "KeyId")
  result.plaintext = fBytes(o, "Plaintext")
  result.blob = fBytes(o, "CiphertextBlob")
  result.ctx = fMap(o, "EncryptionContext")
  result.encAlg = fStr(o, "EncryptionAlgorithm")
  result.dryRun = fBool(o, "DryRun")
  result.keySpec = fStr(o, "KeySpec")
  result.numberOfBytes = fInt(o, "NumberOfBytes")
  result.srcKeyId = fStr(o, "SourceKeyId")
  result.dstKeyId = fStr(o, "DestinationKeyId")
  result.srcCtx = fMap(o, "SourceEncryptionContext")
  result.dstCtx = fMap(o, "DestinationEncryptionContext")
  result.srcAlg = fStr(o, "SourceEncryptionAlgorithm")
  result.dstAlg = fStr(o, "DestinationEncryptionAlgorithm")
  result.customStore = fStr(o, "CustomKeyStoreId")
  result.message = fBytes(o, "Message")
  result.msgType = fStr(o, "MessageType")
  result.sigAlg = fStr(o, "SigningAlgorithm")
  result.macAlg = fStr(o, "MacAlgorithm")
  result.mac = fBytes(o, "Mac")
  result.signature = fBytes(o, "Signature")

const knownAlgorithms = [
  "RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256", "SM2PKE", "SYMMETRIC_DEFAULT",
  "RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512",
  "RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512", "ECDSA_SHA_256",
  "ECDSA_SHA_384", "ECDSA_SHA_512", "SM2DSA", "HMAC_SHA_224", "HMAC_SHA_256",
  "HMAC_SHA_384", "HMAC_SHA_512",
]

proc badAlgorithm(field, given: string): ref Refuse =
  if given in knownAlgorithms:
    return refuseErr(
      400,
      "InvalidKeyUsageException",
      "Algorithm " & given & " is incompatible with the key",
      "bad_algorithm",
      false,
    )
  refuseErr(
    400,
    "ValidationException",
    field & " is not a known algorithm",
    "bad_request",
    false,
  )

proc maxOf(k: Key): int =
  (if k.maxBytes > 0: k.maxBytes else: DefaultMaxBytes)

proc canon(name: string): string =
  name

proc anyLine(ctx: string, ok: proc(l: string): bool): bool =
  for l in ctx.split('\n'):
    if ok(l):
      return true

proc aadOf(c: Ctx, name: string, k: Key, ctx: Table[string, string]): string =
  if k.aad.mode == "fixed":
    if ctx.len > 0:
      raise refuseErr(
        400, "ValidationException", "this key takes no encryption context",
        "bad_context", false,
      )
    return k.fixedAad(name)
  if ctx.len == 0:
    raise refuseErr(
      400, "ValidationException", "this key needs an encryption context", "bad_context",
      false,
    )
  var names: seq[string]
  for n, v in ctx:
    if n == "" or n.contains({'=', '\n'}) or v.contains('\n'):
      raise refuseErr(
        400, "ValidationException",
        "an encryption context name or value has a forbidden character", "bad_context",
        false,
      )
    names.add n
  names.sort()
  var lines: seq[string]
  for n in names:
    lines.add n & "=" & ctx[n]
  let aad = lines.join("\n")
  if aad.len > maxContext:
    raise refuseErr(
      400, "ValidationException", "the encryption context is too long", "bad_context",
      false,
    )
  c.ev.context = aad
  let client = c.client
  let g = c.g
  if not anyLine(
    aad,
    proc(l: string): bool =
      g.policy.contextOk(client, name, l),
  ):
    raise refuseErr(
      400, "AccessDeniedException",
      "the client has no right to this encryption context", "forbidden_context", false,
    )
  if not anyLine(
    aad,
    proc(l: string): bool =
      contextAllowed(k, l),
  ):
    raise refuseErr(
      400, "ValidationException", "this encryption context is not allowed for this key",
      "bad_context", false,
    )
  aad

proc bindAad(name: string, ver: int, aad: string): string =
  "hsmgate/kmsjson/blob/v2\0" & char(name.len) & name & char((ver shr 8) and 255) &
    char(ver and 255) & aad

proc makeBlob(name: string, ver: int, text: string): seq[byte] =
  cast[seq[byte]](blobMagic & char(name.len) & name & char((ver shr 8) and 255) &
    char(ver and 255) & text)

proc parseBlob(b: seq[byte], name: var string, ver: var int, text: var string): bool =
  if b.len < blobMagic.len + 1 + 1 + 2 + 1 or
      cast[string](b[0 ..< blobMagic.len]) != blobMagic:
    return false
  let n = int(b[blobMagic.len])
  let rest = b[blobMagic.len + 1 .. ^1]
  if n == 0 or rest.len < n + 2 + 1:
    return false
  name = cast[string](rest[0 ..< n])
  ver = (int(rest[n]) shl 8) or int(rest[n + 1])
  text = cast[string](rest[n + 2 .. ^1])
  if ver < 1:
    return false
  let tag = text.split('.')[0]
  text.contains('.') and tag in ["ecies2", "ecies3", "ecies4"]

proc target(
    c: Ctx,
    id: string,
    ver0: int,
    op: string,
    ctx: Table[string, string],
    name: var string,
    ver: var int,
    key: var Key,
    aad: var string,
) =
  let f = c.f
  let g = c.g
  var idVer: int
  if not resolve(g, id, name, idVer) or not g.policy.allowed(c.client, name):
    raise refuseErr(
      400, "AccessDeniedException",
      "the key does not exist or the client has no right to it", "forbidden", false,
    )
  ver = if ver0 == 0: idVer else: ver0
  key = g.cfg.keys[g.cfg.findKey(name)][1]
  c.ev.key = name
  var want = UsageEncryptDecrypt
  case op
  of "sign", "verify":
    want = UsageSignVerify
  of "generate_mac", "verify_mac":
    want = UsageMac
  else:
    discard
  if key.usage != want:
    raise refuseErr(400, "InvalidKeyUsageException", usageErrText2, "bad_usage", false)
  case g.policy.check(c.client, name, op)
  of dForbidden:
    raise refuseErr(
      400,
      "AccessDeniedException",
      "the client has no right to " & op & " with this key",
      "forbidden",
      false,
    )
  of dThrottled:
    raise refuseErr(
      400, "ThrottlingException", "rate limit exceeded", "throttled", true, "5"
    )
  of dAllow:
    discard
  if ver == 0:
    ver = key.versions.len
  if ver < 1 or ver > key.versions.len:
    raise refuseErr(
      400, "InvalidCiphertextException", "the ciphertext is not valid for this key",
      "bad_ciphertext", false,
    )
  aad = ""
  if want == UsageEncryptDecrypt:
    aad = aadOf(c, name, key, ctx)

proc tokenRefuse(e: ref Exception): ref Refuse =
  if e of TokenLocked:
    refuseErr(500, "KeyUnavailableException", "the token is locked", "locked", true)
  elif e of TokenUnavailable:
    refuseErr(
      500, "KeyUnavailableException", "the token is not available", "unavailable", true
    )
  else:
    refuseErr(500, "KMSInternalException", "internal error", "internal_error", true)

proc take(c: Ctx) =
  if not c.f.gate.take():
    raise refuseErr(400, "ThrottlingException", "the service is busy", "busy", true)

proc seal(
    c: Ctx, name: string, ver: int, key: Key, plain: seq[byte], aad: string
): seq[byte] =
  take(c)
  defer:
    c.f.gate.release()
  try:
    let point = pointOf(c.g.tokens, key.versions[ver - 1])
    let suite = (
      case c.g.cfg.sealSuite
      of "ecies3": ecies3
      of "ecies4": ecies4
      else: ecies2
    )
    let text = ecies.seal(suite, point, plain, cast[seq[byte]](bindAad(name, ver, aad)))
    makeBlob(name, ver, text)
  except TokenError:
    raise tokenRefuse(getCurrentException())

proc openBlob(c: Ctx, name: string, key: Key, ver: int, text, aad: string): seq[byte] =
  take(c)
  defer:
    c.f.gate.release()
  var plain: seq[byte]
  try:
    case openSealed(
      c.g.tokens, key.versions[ver - 1], text, bindAad(name, ver, aad), plain
    )
    of ofNone:
      discard
    else:
      raise refuseErr(
        400, "InvalidCiphertextException",
        "the ciphertext cannot be opened with this key and context", "bad_ciphertext",
        false,
      )
  except TokenError:
    raise tokenRefuse(getCurrentException())
  if plain.len > maxOf(key):
    wipe(plain)
    raise refuseErr(
      400, "InvalidCiphertextException",
      "the data is larger than max_bytes of this key", "too_large", false,
    )
  plain

proc dry(r: CReq) =
  if r.dryRun:
    raise refuseErr(
      400, "DryRunOperationException",
      "the request would have succeeded, but the DryRun option is set", "dry_run", false,
    )

proc source(
    c: Ctx,
    blob: seq[byte],
    id: string,
    ctx: Table[string, string],
    name: var string,
    ver: var int,
    key: var Key,
    text: var string,
    aad: var string,
) =
  var bname: string
  var bver: int
  if not parseBlob(blob, bname, bver, text):
    raise refuseErr(
      400, "InvalidCiphertextException", "the ciphertext is not valid",
      "bad_ciphertext", false,
    )
  if id != "":
    var given: string
    var iv: int
    if not resolve(c.g, id, given, iv) or not c.g.policy.allowed(c.client, given):
      raise refuseErr(
        400, "AccessDeniedException",
        "the key does not exist or the client has no right to it", "forbidden", false,
      )
    if given != bname:
      c.ev.key = given
      raise refuseErr(
        400, "IncorrectKeyException", "the key does not match the ciphertext",
        "wrong_key", false,
      )
  target(c, bname, bver, "decrypt", ctx, name, ver, key, aad)

proc okAlg(a: string): bool =
  a == "" or a == algName

proc cEncrypt(c: Ctx, r: CReq): JsonNode =
  if not okAlg(r.encAlg):
    raise badAlgorithm("EncryptionAlgorithm", r.encAlg)
  var name, aad: string
  var ver: int
  var key: Key
  target(c, r.keyId, 0, "encrypt", r.ctx, name, ver, key, aad)
  let mx = min(maxPlaintext, maxOf(key))
  if r.plaintext.len == 0 or r.plaintext.len > mx:
    raise refuseErr(
      400,
      "ValidationException",
      "Plaintext must be 1 to " & $mx & " bytes",
      "bad_request",
      false,
    )
  dry(r)
  let blob = seal(c, name, ver, key, r.plaintext, aad)
  %*{
    "CiphertextBlob": b64encode(blob),
    "KeyId": arnFor(c.g, r.keyId, name),
    "EncryptionAlgorithm": algName,
  }

proc cDecrypt(c: Ctx, r: CReq): JsonNode =
  if not okAlg(r.encAlg):
    raise badAlgorithm("EncryptionAlgorithm", r.encAlg)
  var name, text, aad: string
  var ver: int
  var key: Key
  source(c, r.blob, r.keyId, r.ctx, name, ver, key, text, aad)
  dry(r)
  var plain = openBlob(c, name, key, ver, text, aad)
  defer:
    wipe(plain)
  %*{
    "KeyId": arnFor(c.g, r.keyId, name),
    "Plaintext": b64encode(plain),
    "EncryptionAlgorithm": algName,
  }

proc cReencrypt(c: Ctx, r: CReq): JsonNode =
  if not okAlg(r.srcAlg) or not okAlg(r.dstAlg):
    raise badAlgorithm("EncryptionAlgorithm", r.srcAlg & r.dstAlg)
  if r.dstKeyId == "":
    raise refuseErr(
      400, "ValidationException", "DestinationKeyId is required", "bad_request", false
    )
  var sname, text, saad, dname, daad: string
  var sver, dver: int
  var skey, dkey: Key
  source(c, r.blob, r.srcKeyId, r.srcCtx, sname, sver, skey, text, saad)
  target(c, r.dstKeyId, 0, "encrypt", r.dstCtx, dname, dver, dkey, daad)
  c.ev.key = sname
  c.ev.context = "to=" & dname
  dry(r)
  var plain = openBlob(c, sname, skey, sver, text, saad)
  defer:
    wipe(plain)
  let blob = seal(c, dname, dver, dkey, plain, daad)
  %*{
    "CiphertextBlob": b64encode(blob),
    "SourceKeyId": arnFor(c.g, r.srcKeyId, sname),
    "KeyId": arnFor(c.g, r.dstKeyId, dname),
    "SourceEncryptionAlgorithm": algName,
    "DestinationEncryptionAlgorithm": algName,
  }

proc cDataKey(c: Ctx, op: string, r: CReq): JsonNode =
  if not okAlg(r.encAlg):
    raise badAlgorithm("EncryptionAlgorithm", r.encAlg)
  let bad = refuseErr(
    400,
    "ValidationException",
    "KeySpec must be AES_128 or AES_256, or NumberOfBytes 1 to " & $maxRandom,
    "bad_request",
    false,
  )
  var n = 0
  if r.keySpec != "" and r.numberOfBytes.isSome:
    raise refuseErr(
      400, "ValidationException", "give KeySpec or NumberOfBytes, not both",
      "bad_request", false,
    )
  elif r.keySpec == "AES_256":
    n = 32
  elif r.keySpec == "AES_128":
    n = 16
  elif r.keySpec == "" and r.numberOfBytes.isSome:
    n = r.numberOfBytes.get
  else:
    raise bad
  if n < 1 or n > maxRandom:
    raise bad
  var name, aad: string
  var ver: int
  var key: Key
  target(c, r.keyId, 0, "encrypt", r.ctx, name, ver, key, aad)
  dry(r)
  var dek = randomBytes(n)
  defer:
    wipe(dek)
  let blob = seal(c, name, ver, key, dek, aad)
  result = %*{"CiphertextBlob": b64encode(blob), "KeyId": arnFor(c.g, r.keyId, name)}
  if op == "GenerateDataKey":
    result["Plaintext"] = %b64encode(dek)

proc cRandom(c: Ctx, r: CReq): JsonNode =
  let bad = refuseErr(
    400,
    "ValidationException",
    "NumberOfBytes must be 1 to " & $maxRandom,
    "bad_request",
    false,
  )
  if r.numberOfBytes.isNone:
    raise bad
  let n = r.numberOfBytes.get
  if n < 1 or n > maxRandom:
    raise bad
  if c.g.policy.checkList(c.client) != dAllow:
    raise
      refuseErr(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
  var b = randomBytes(n)
  defer:
    wipe(b)
  %*{"Plaintext": b64encode(b)}

proc messageMark(c: Ctx, label: string, hash: openArray[byte]) =
  if c.g.cfg.kmsjsonAuditMessagePrefix:
    c.ev.context = label & "=" & toHex(hash)[0 ..< 12]

proc digestOf(c: Ctx, r: CReq): seq[byte] =
  if r.sigAlg != "ECDSA_SHA_256":
    raise badAlgorithm("SigningAlgorithm", r.sigAlg)
  case r.msgType
  of "", "RAW":
    if r.message.len == 0 or r.message.len > maxMessage:
      raise refuseErr(
        400,
        "ValidationException",
        "Message must be 1 to " & $maxMessage &
          " bytes (use MessageType DIGEST for more)",
        "bad_request",
        false,
      )
    @(sha256(r.message))
  of "DIGEST":
    if r.message.len != 32:
      raise refuseErr(
        400, "ValidationException", "a DIGEST for ECDSA_SHA_256 is 32 bytes",
        "bad_request", false,
      )
    r.message
  else:
    raise refuseErr(
      400, "ValidationException", "MessageType must be RAW or DIGEST", "bad_request",
      false,
    )

proc cSign(c: Ctx, r: CReq): JsonNode =
  var name, aad: string
  var ver: int
  var key: Key
  target(c, r.keyId, 0, "sign", initTable[string, string](), name, ver, key, aad)
  let digest = digestOf(c, r)
  messageMark(c, "digest", digest)
  dry(r)
  take(c)
  defer:
    c.f.gate.release()
  var sig: seq[byte]
  try:
    sig = signOne(c.g.tokens, key.versions[ver - 1], digest)
  except TokenError:
    raise tokenRefuse(getCurrentException())
  %*{
    "KeyId": arnFor(c.g, r.keyId, name),
    "Signature": b64encode(sig),
    "SigningAlgorithm": "ECDSA_SHA_256",
  }

proc pinnedVersion(c: Ctx, id: string): int =
  var n: string
  var v: int
  discard resolve(c.g, id, n, v)
  v

proc cVerify(c: Ctx, r: CReq): JsonNode =
  let pinned = pinnedVersion(c, r.keyId)
  var name, aad: string
  var ver: int
  var key: Key
  target(c, r.keyId, 0, "verify", initTable[string, string](), name, ver, key, aad)
  let digest = digestOf(c, r)
  messageMark(c, "digest", digest)
  if r.signature.len == 0 or r.signature.len > 128:
    raise refuseErr(
      400, "ValidationException", "Signature must be an ASN.1 DER ECDSA signature",
      "bad_request", false,
    )
  dry(r)
  take(c)
  defer:
    c.f.gate.release()
  var versions = @[ver]
  if pinned == 0:
    versions = @[]
    for v in countdown(key.versions.len, 1):
      versions.add v
  var valid = false
  for v in versions:
    try:
      let point = pointOf(c.g.tokens, key.versions[v - 1])
      if ecdsaVerifyDer(point, digest, r.signature):
        (valid = true; break )
    except TokenError:
      raise tokenRefuse(getCurrentException())
  if not valid:
    raise refuseErr(
      400, "KMSInvalidSignatureException",
      "the signature is not valid for this message and key", "bad_signature_value",
      false,
    )
  %*{
    "KeyId": arnFor(c.g, r.keyId, name),
    "SignatureValid": true,
    "SigningAlgorithm": "ECDSA_SHA_256",
  }

proc macAlgorithm(k: Key): string =
  "HMAC_SHA_" & $k.macBits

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

proc cMac(c: Ctx, op: string, r: CReq): JsonNode =
  let generate = op == "GenerateMac"
  let right = if generate: "generate_mac" else: "verify_mac"
  let pinned = pinnedVersion(c, r.keyId)
  var name, aad: string
  var ver: int
  var key: Key
  target(c, r.keyId, 0, right, initTable[string, string](), name, ver, key, aad)
  let alg = macAlgorithm(key)
  if r.macAlg != alg:
    raise badAlgorithm("MacAlgorithm", r.macAlg)
  if r.message.len == 0 or r.message.len > maxMessage:
    raise refuseErr(
      400,
      "ValidationException",
      "Message must be 1 to " & $maxMessage & " bytes",
      "bad_request",
      false,
    )
  if not generate and (r.mac.len == 0 or r.mac.len > 64):
    raise refuseErr(
      400, "ValidationException", "Mac must be 1 to 64 bytes", "bad_request", false
    )
  messageMark(c, "msg", sha256(r.message))
  dry(r)
  proc keyOf(v: int): seq[byte] =
    take(c)
    defer:
      c.f.gate.release()
    try:
      macKey(c.g.tokens, key.versions[v - 1])
    except TokenError:
      raise tokenRefuse(getCurrentException())

  if generate:
    var k = keyOf(ver)
    defer:
      wipe(k)
    return %*{
      "Mac": b64encode(hmacOf(key, k, r.message)),
      "MacAlgorithm": alg,
      "KeyId": arnFor(c.g, r.keyId, name),
    }
  var versions = @[ver]
  if pinned == 0:
    versions = @[]
    for v in countdown(key.versions.len, 1):
      versions.add v
  var valid = false
  for v in versions:
    var k = keyOf(v)
    valid = ctEqual(hmacOf(key, k, r.message), r.mac)
    wipe(k)
    if valid:
      break
  if not valid:
    raise refuseErr(
      400, "KMSInvalidMacException", "the MAC is not valid for this message and key",
      "bad_mac", false,
    )
  %*{"KeyId": arnFor(c.g, r.keyId, name), "MacValid": true, "MacAlgorithm": alg}

proc cryptoOp(c: Ctx, op: string, o: JsonNode): JsonNode =
  let r = readCReq(o)
  let rec = field(o, "Recipient")
  if rec.isSome and rec.get.kind != JNull:
    raise refuseErr(
      400, "ValidationException",
      "Recipient (an attestation document) is not supported", "bad_request", false,
    )
  if r.customStore != "":
    raise refuseErr(
      400, "ValidationException", "custom key stores are not supported", "bad_request",
      false,
    )
  case op
  of "GenerateRandom":
    cRandom(c, r)
  of "GenerateMac", "VerifyMac":
    cMac(c, op, r)
  of "Sign":
    cSign(c, r)
  of "Verify":
    cVerify(c, r)
  of "Encrypt":
    cEncrypt(c, r)
  of "Decrypt":
    cDecrypt(c, r)
  of "ReEncrypt":
    cReencrypt(c, r)
  else:
    cDataKey(c, op, r)

proc isCryptoOp(op: string): bool =
  op in [
    "Encrypt", "Decrypt", "ReEncrypt", "GenerateDataKey",
    "GenerateDataKeyWithoutPlaintext", "GenerateRandom", "Sign", "Verify",
    "GenerateMac", "VerifyMac",
  ]

proc serveKmsjson*(f: Face, r: HttpRequest, peer: Peer): HttpResponse =
  let g = f.current
  let rid = requestId(r)
  let op = r.header("x-amz-target")[targetStart.len .. ^1]
  var ev =
    Event(tlsGroup: peer.tlsGroup, requestId: rid, face: faceName, op: op.toLowerAscii)
  if not knownOp(op):
    ev.op = "unknown"
  template withIds(x: HttpResponse): HttpResponse =
    block:
      var rr = x
      rr.addHeader("X-Request-Id", rid)
      rr.addHeader("x-amzn-RequestId", rid)
      rr

  template refuse(status: int, typ, msg, res: string, retry: bool): HttpResponse =
    block:
      ev.result = res
      discard f.auditLog.write(ev)
      withIds(fail(status, typ, msg, retry))

  if not g.cfg.kmsjsonEnabled or r.rawPath != "/":
    return withIds(fail(404, "UnknownOperationException", "unknown operation", false))
  if r.body.len > maxBody:
    return refuse(
      400, "ValidationException", "the request body is too large or cannot be read",
      "bad_request", false,
    )
  var (client, known) = g.identify(peer)
  var certless = false
  let nowSec = getTime().toUnix
  if not known:
    if peer.verified: # a certificate was shown and the policy does not know it
      return refuse(
        403, "AccessDeniedException", "the client is not known to the service",
        "unauthenticated", false,
      )
    certless = true
    client = ""
    # only a request with no certificate is counted and blocked by address: a client that showed a certificate is already known, and a
    # peer must not be able to lock out the clients behind the same address by sending bad signatures
    if f.fails.blocked(peer.remoteAddr, nowSec):
      var rr = refuse(
        400, "ThrottlingException", "too many refused signatures from this address",
        "throttled_auth", true,
      )
      rr.addHeader("Retry-After", "60")
      return rr
  template count() =
    if certless:
      f.fails.add(peer.remoteAddr, nowSec)

  var akid = ""
  let sigErr = verify(
    r,
    r.body,
    g.cfg.kmsjsonRegion,
    "kms",
    proc(a: string): Option[string] {.gcsafe.} =
      if a in g.creds:
        some g.creds[a].secret
      else:
        none(string),
    getTime().toUnix,
    akid,
  )
  if sigErr != seNone:
    var typ = "InvalidSignatureException"
    var res = "bad_signature"
    case sigErr
    of seMissing:
      typ = "MissingAuthenticationTokenException"
      res = "unsigned"
    of seUnknown:
      typ = "UnrecognizedClientException"
      res = "unknown_access_key"
    of seMalformed:
      typ = "IncompleteSignatureException"
      res = "malformed_signature"
    else:
      discard
    count()
    return refuse(400, typ, errText(sigErr), res, false)
  let cred = g.creds[akid]
  if certless and not cred.noCert:
    count()
    return refuse(
      403, "AccessDeniedException", "the client is not known to the service",
      "unauthenticated", false,
    )
  if cred.allowFrom.len > 0 and not addrAllowed(cred.allowFrom, peer.remoteAddr):
    count()
    return refuse(
      403, "AccessDeniedException", "the credential may not be used from this address",
      "address_refused", false,
    )
  if client != "" and client != cred.client:
    return refuse(
      403, "AccessDeniedException",
      "the credential does not belong to the client certificate", "credential_mismatch",
      false,
    )
  client = cred.client
  ev.client = client
  if not f.auditLog.healthy and
      not f.auditLog.write(
        Event(requestId: rid, face: faceName, op: "audit-probe", result: "probe")
      ):
    var rr = withIds(fail(500, "KMSInternalException", "audit log unavailable", true))
    rr.addHeader("Retry-After", "5")
    return rr
  template succeed(payload: JsonNode): HttpResponse =
    block:
      ev.result = "ok"
      if not f.auditLog.write(ev):
        var rr =
          withIds(fail(500, "KMSInternalException", "audit log unavailable", true))
        rr.addHeader("Retry-After", "5")
        rr
      else:
        withIds(reply(200, payload))

  template tokenFail(): HttpResponse =
    block:
      let e = getCurrentException()
      if e of TokenLocked:
        refuse(500, "KeyUnavailableException", "the token is locked", "locked", true)
      elif e of TokenUnavailable:
        refuse(
          500, "KeyUnavailableException", "the token is not available", "unavailable",
          true,
        )
      else:
        refuse(500, "KMSInternalException", "internal error", "internal_error", true)

  if isCryptoOp(op):
    var o: JsonNode
    try:
      o = parseJson(r.body)
    except CatchableError:
      return refuse(
        400, "SerializationException", "the request is not valid JSON", "bad_request",
        false,
      )
    if o.kind == JNull:
      o = newJObject()
    if o.kind != JObject:
      return refuse(
        400, "SerializationException", "the request is not valid JSON", "bad_request",
        false,
      )
    let c = Ctx(f: f, g: g, client: client, ev: ev)
    try:
      let payload = cryptoOp(c, op, o)
      c.ev.result = "ok"
      if not f.auditLog.write(c.ev):
        var rr =
          withIds(fail(500, "KMSInternalException", "audit log unavailable", true))
        rr.addHeader("Retry-After", "5")
        return rr
      return withIds(reply(200, payload))
    except Refuse as e:
      c.ev.result = e.res
      discard f.auditLog.write(c.ev)
      var rr = withIds(fail(e.status, e.typ, e.msg, e.retry))
      if e.retryAfter != "":
        rr.addHeader("Retry-After", e.retryAfter)
      return rr
  case op
  of "ListKeys", "ListAliases":
    if g.policy.checkList(client) != dAllow:
      return
        refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
    var names: seq[string]
    for (n, k) in g.cfg.keys:
      if k.kmsjson and g.policy.allowed(client, n):
        names.add n
    names.sort()
    if op == "ListKeys":
      var keys = newJArray()
      for n in names:
        keys.add %*{"KeyId": n, "KeyArn": arn(g, n)}
      return succeed(%*{"Keys": keys, "Truncated": false})
    var aliases = newJArray()
    for n in names:
      aliases.add %*{
        "AliasName": "alias/" & n,
        "AliasArn":
          "arn:hsmgate:kms:" & g.cfg.kmsjsonRegion & ":" & account & ":alias/" & n,
        "TargetKeyId": n,
        "CreationDate": created,
        "LastUpdatedDate": created,
      }
    return succeed(%*{"Aliases": aliases, "Truncated": false})
  of "GetPublicKey", "DescribeKey", "DeriveSharedSecret":
    discard
  else:
    return refuse(
      400, "UnsupportedOperationException",
      "the operation is not supported by this service", "unsupported", false,
    )
  var req: JsonNode
  try:
    req = parseJson(r.body)
  except CatchableError:
    return refuse(
      400, "SerializationException", "the request is not valid JSON", "bad_request",
      false,
    )
  if req.kind != JObject:
    return refuse(
      400, "SerializationException", "the request is not valid JSON", "bad_request",
      false,
    )
  proc str(n: JsonNode, k: string): string =
    if n.hasKey(k) and n[k].kind == JString:
      n[k].getStr
    else:
      ""

  let keyId = req.str("KeyId")
  var name: string
  var ver: int
  if not resolve(g, keyId, name, ver) or not g.policy.allowed(client, name):
    ev.key = ""
    return refuse(
      400, "AccessDeniedException",
      "the key does not exist or the client has no right to it", "forbidden", false,
    )
  ev.key = name
  let key = g.cfg.keys[g.cfg.findKey(name)][1]
  if ver == 0:
    ver = key.versions.len
  let version = key.versions[ver - 1]
  if key.usage in [UsageEncryptDecrypt, UsageMac]:
    case op
    of "DescribeKey":
      if g.policy.checkMeta(client, name) != dAllow:
        return
          refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
      return succeed(%*{"KeyMetadata": metadata(g, name, ver, key)})
    of "GetPublicKey":
      return refuse(
        400, "UnsupportedOperationException",
        "the key is a symmetric key: it has no public key", "unsupported", false,
      )
    else:
      return refuse(400, "InvalidKeyUsageException", usageErrText, "bad_usage", false)
  if key.usage == UsageSignVerify and op == "DeriveSharedSecret":
    return refuse(400, "InvalidKeyUsageException", usageErrText, "bad_usage", false)
  if op != "DeriveSharedSecret":
    if g.policy.checkMeta(client, name) != dAllow:
      return
        refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
    if not f.gate.take():
      return refuse(400, "ThrottlingException", "the service is busy", "busy", true)
    defer:
      f.gate.release()
    var point: seq[byte]
    try:
      point = pointOf(g.tokens, version)
    except TokenError:
      return tokenFail()
    if op == "GetPublicKey":
      var o = %*{
        "KeyId": arnFor(g, keyId, name),
        "PublicKey": b64encode(spki(point)),
        "KeySpec": keySpec,
        "CustomerMasterKeySpec": keySpec,
        "KeyUsage": "KEY_AGREEMENT",
        "KeyAgreementAlgorithms": ["ECDH"],
      }
      if key.usage == UsageSignVerify:
        o.delete("KeyAgreementAlgorithms")
        o["KeyUsage"] = %"SIGN_VERIFY"
        o["SigningAlgorithms"] = %*["ECDSA_SHA_256"]
      return succeed(o)
    return succeed(%*{"KeyMetadata": metadata(g, name, ver, key)})
  # DeriveSharedSecret
  case g.policy.check(client, name, "derive")
  of dForbidden:
    return refuse(
      400, "AccessDeniedException", "the client has no right to derive with this key",
      "forbidden", false,
    )
  of dThrottled:
    var rr =
      refuse(400, "ThrottlingException", "rate limit exceeded", "throttled", true)
    rr.addHeader("Retry-After", "5")
    return rr
  of dAllow:
    discard
  if req.str("KeyAgreementAlgorithm") != "ECDH":
    return refuse(
      400, "ValidationException", "KeyAgreementAlgorithm must be ECDH", "bad_request",
      false,
    )
  if req.hasKey("Recipient") and req["Recipient"].kind != JNull:
    return refuse(
      400, "ValidationException",
      "Recipient (an attestation document) is not supported", "bad_request", false,
    )
  var der: seq[byte]
  let pk = req.str("PublicKey")
  if not b64decode(pk, der) or der.len == 0 or der.len > 8192:
    return refuse(
      400, "ValidationException",
      "PublicKey must be a base64 DER SubjectPublicKeyInfo of at most 8192 bytes",
      "bad_request", false,
    )
  var peerPt: seq[byte]
  let why = peerPoint(der, peerPt)
  if why != "":
    return refuse(400, "ValidationException", why, "bad_request", false)
  ev.context = "peer=" & toHex(sha256(peerPt))[0 ..< 12]
  if req.hasKey("DryRun") and req["DryRun"].kind == JBool and req["DryRun"].getBool:
    return refuse(
      400, "DryRunOperationException",
      "the request would have succeeded, but the DryRun option is set", "dry_run", false,
    )
  if not f.gate.take():
    return refuse(400, "ThrottlingException", "the service is busy", "busy", true)
  defer:
    f.gate.release()
  var z: seq[byte]
  try:
    z = deriveOne(g.tokens, version, peerPt)
  except TokenError:
    return tokenFail()
  defer:
    wipe(z)
  succeed(
    %*{
      "KeyId": arnFor(g, keyId, name),
      "KeyAgreementAlgorithm": "ECDH",
      "SharedSecret": b64encode(z),
    }
  )
