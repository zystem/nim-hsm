## The REST face (docs/specs/kms-rest.md): the REST API of a cloud key vault the way its client libraries speak it, JSON over
## HTTPS with a bearer token from an OAuth 2.0 token endpoint of the face. Port of internal/face/kmsrest.
import std/[json, tables, strutils, options, times, parseutils]
import
  ./[config, audit, ecies, crypto, http, b64, util, creds, transit, jwt, ops, kmsjson]

const
  faceName = "kmsrest"
  maxBody = 128 shl 10
  maxPlain = 64 shl 10
  maxRandom = 128
  assertionTy = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
  tokenSuffix = "/oauth2/v2.0/token"
  resource = "https://vault.azure.net"

type RestFace* = ref object
  face*: Face
  tokens*: AccessTokens
  fails: Failures
    ## the refused credentials of this face by address (the other faces count their own)
  created: int64

proc newRestFace*(f: Face): RestFace =
  RestFace(
    face: f, tokens: newAccessTokens(), fails: newFailures(), created: getTime().toUnix
  )

proc tokenPath(g: Generation): string =
  "/" & g.cfg.kmsrestTenant & tokenSuffix

proc discoveryPath(g: Generation): string =
  "/" & g.cfg.kmsrestTenant & "/v2.0/.well-known/openid-configuration"

proc handles*(r: RestFace, req: HttpRequest): bool =
  let g = r.face.current
  let p = req.path
  p == "/keys" or p.startsWith("/keys/") or p == "/rng" or p == tokenPath(g) or
    p == discoveryPath(g)

# ---------------------------------------------------------------- answers

proc jsonReply(status: int, n: JsonNode, ct: string): HttpResponse =
  HttpResponse(status: status, headers: @[("Content-Type", ct)], body: goJson(n) & "\n")

proc oauthError(status: int, code, desc: string): HttpResponse =
  result =
    jsonReply(status, %*{"error": code, "error_description": desc}, "application/json")
  result.addHeader("Cache-Control", "no-store")

proc writeError(status: int, code, msg: string): HttpResponse =
  result = jsonReply(
    status,
    %*{"error": {"code": code, "message": msg}},
    "application/json; charset=utf-8",
  )
  if status == 429 or status == 503:
    result.addHeader("Retry-After", "5")

type Kerr = object of CatchableError
  status: int
  code, res: string

proc kerr(status: int, code, msg, res: string): ref Kerr =
  result = newException(Kerr, msg)
  result.status = status
  result.code = code
  result.res = res

proc fromOps(e: ref OpsError): ref Kerr =
  case e.kind
  of okDenied:
    kerr(403, "Forbidden", e.msg, e.result)
  of okUsage, okInvalid, okBadCiphertext:
    kerr(400, "BadParameter", e.msg, e.result)
  of okThrottled, okBusy:
    kerr(429, "Throttled", e.msg, e.result)
  of okLocked, okUnavailable:
    kerr(503, "ServiceUnavailable", e.msg, e.result)
  of okInternal:
    kerr(500, "InternalServerError", "internal error", e.result)

proc bad(res, msg: string): ref Kerr =
  kerr(400, "BadParameter", msg, res)

# ---------------------------------------------------------------- base64url and forms

proc urlEnc(b: openArray[byte]): string =
  b64encode(b).replace('+', '-').replace('/', '_').strip(chars = {'='}, leading = false)

proc urlDec(s: string, outp: var seq[byte]): bool =
  var t = s.strip(chars = {'='}, leading = false)
  for c in t:
    if not (c in {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_'}):
      return false
  if t.len mod 4 == 1:
    return false
  t = t.replace('-', '+').replace('_', '/')
  while t.len mod 4 != 0:
    t.add '='
  b64decode(t, outp)

proc formDecode(s: string): Table[string, string] =
  for kv in s.split('&'):
    if kv == "":
      continue
    let i = kv.find('=')
    var k =
      if i < 0:
        kv
      else:
        kv[0 ..< i]
    var v =
      if i < 0:
        ""
      else:
        kv[i + 1 .. ^1]
    proc dec(x: string): string =
      var o = ""
      var j = 0
      while j < x.len:
        if x[j] == '+':
          o.add ' '
          inc j
        elif x[j] == '%' and j + 2 < x.len + 0 and j + 2 <= x.high and
            x[j + 1] in HexDigits and x[j + 2] in HexDigits:
          o.add char(parseHexInt(x[j + 1 .. j + 2]))
          j += 3
        else:
          o.add x[j]
          inc j
      o

    k = dec(k)
    if k notin result:
      result[k] = dec(v)

# ---------------------------------------------------------------- the face

proc kidOf(host, name: string, ver: int): string =
  result = "https://" & host & "/keys/" & name
  if ver > 0:
    let h = toHex(ver, 32).toLowerAscii
    result.add "/" & h

proc parseVersion(v: string, n: var int): bool =
  ## "" is the latest; else the number of a version in hex, with leading zeros (the service writes 32 digits)
  n = 0
  if v == "":
    return true
  let t = v.strip(chars = {'0'}, trailing = false)
  if t.len == 0 or t.len > 8:
    return false
  var x: int
  if parseHex(t, x) != t.len:
    return false
  if x < 1 or x > MaxVersions:
    return false
  if toHex(x).toLowerAscii.strip(chars = {'0'}, trailing = false) != t:
    return false # the digits are the ones the number makes
  n = x
  true

proc macJose(k: Key): string =
  (if k.usage != UsageMac: "-" else: "HS" & $k.macBits)

type
  Route = object
    op, meth: string
    vers: bool

  Rq = object
    alg, value, digest, aad: string
    count: int
    haveCount: bool

proc routeOf(path: string, name, ver: var string): Option[(string, Route)] =
  const table = {
    "list": Route(op: "list_keys", meth: "GET"),
    "versions": Route(op: "list_versions", meth: "GET"),
    "get": Route(op: "get_key", meth: "GET"),
    "sign": Route(op: "sign", meth: "POST", vers: true),
    "verify": Route(op: "verify", meth: "POST", vers: true),
    "encrypt": Route(op: "encrypt", meth: "POST", vers: true),
    "decrypt": Route(op: "decrypt", meth: "POST", vers: true),
    "wrapkey": Route(op: "wrapkey", meth: "POST", vers: true),
    "unwrapkey": Route(op: "unwrapkey", meth: "POST", vers: true),
    "rng": Route(op: "rng", meth: "POST"),
  }.toTable
  name = ""
  ver = ""
  if path == "/rng":
    return some(("rng", table["rng"]))
  let parts = path["/keys".len .. ^1].split('/')
  case parts.len
  of 1:
    if parts[0] == "":
      return some(("list", table["list"]))
  of 2:
    name = parts[1]
    return some(("get", table["get"]))
  of 3:
    name = parts[1]
    if parts[2] == "versions":
      return some(("versions", table["versions"]))
    if parts[2] in table and table[parts[2]].vers:
      return some((parts[2], table[parts[2]]))
    ver = parts[2]
    return some(("get", table["get"]))
  of 4:
    name = parts[1]
    ver = parts[2]
    if parts[3] in table and table[parts[3]].vers:
      return some((parts[3], table[parts[3]]))
  else:
    discard
  none((string, Route))

type Cx = object
  o: Ops
  client, host: string
  created: int64
  ev: ptr Event

proc attrs(c: Cx): JsonNode =
  %*{
    "enabled": true,
    "created": c.created,
    "updated": c.created,
    "recoveryLevel": "Purgeable",
  }

proc readReq(body: string): Rq =
  var j: JsonNode
  try:
    j = parseJson(body)
  except CatchableError:
    raise bad("bad_request", "the request is not valid JSON")
  if j.kind == JNull:
    return
  if j.kind != JObject:
    raise bad("bad_request", "the request is not valid JSON")
  proc fld(name: string): Option[JsonNode] =
    if j.hasKey(name):
      return some j[name]
    for k, v in j.pairs:
      if cmpIgnoreCase(k, name) == 0:
        return some v

  for n in ["alg", "value", "digest", "aad"]:
    let f = fld(n)
    if f.isSome and f.get.kind != JNull:
      if f.get.kind != JString:
        raise bad("bad_request", "the request is not valid JSON")
      case n
      of "alg":
        result.alg = f.get.getStr
      of "value":
        result.value = f.get.getStr
      of "digest":
        result.digest = f.get.getStr
      else:
        result.aad = f.get.getStr
  let cnt = fld("count")
  if cnt.isSome and cnt.get.kind != JNull:
    if cnt.get.kind != JInt:
      raise bad("bad_request", "the request is not valid JSON")
    result.count = cnt.get.getInt
    result.haveCount = true

proc keyOf(c: Cx, name: string): Key =
  try:
    result = c.o.key(c.client, name)
    c.ev.key = name
  except OpsError as e:
    raise fromOps(e)

proc bundle(c: Cx, name: string, ver: int, k: Key): JsonNode =
  var key = %*{"kid": kidOf(c.host, name, ver)}
  case k.usage
  of UsageSignVerify:
    var point: seq[byte]
    var v2: int
    try:
      (point, v2) = c.o.publicKey(c.client, name, ver)
    except OpsError as e:
      raise fromOps(e)
    key = %*{
      "kid": kidOf(c.host, name, v2),
      "kty": "EC-HSM",
      "crv": "P-256",
      "key_ops": ["sign", "verify"],
      "x": urlEnc(point[1 ..< 33]),
      "y": urlEnc(point[33 ..< 65]),
    }
  of UsageMac:
    key["kty"] = %"oct-HSM"
    key["key_ops"] = %*["sign", "verify"]
  else:
    key["kty"] = %"oct-HSM"
    key["key_ops"] = %*["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  %*{"key": key, "attributes": attrs(c)}

proc runOp(c: Cx, op, name: string, ver0: int, body: string): JsonNode =
  var ver = ver0
  case op
  of "list_keys":
    var names: seq[string]
    try:
      names = c.o.list(c.client)
    except OpsError as e:
      raise fromOps(e)
    var items = newJArray()
    for n in names:
      items.add %*{"kid": kidOf(c.host, n, 0), "attributes": attrs(c)}
    return %*{"value": items, "nextLink": newJNull()}
  of "list_versions", "get_key":
    let k = keyOf(c, name)
    try:
      discard c.o.describe(c.client, name)
    except OpsError as e:
      raise fromOps(e)
    if op == "list_versions":
      var items = newJArray()
      for v in 1 .. k.versions.len:
        items.add %*{"kid": kidOf(c.host, name, v), "attributes": attrs(c)}
      return %*{"value": items, "nextLink": newJNull()}
    if ver > k.versions.len:
      raise kerr(404, "KeyNotFound", "no such version", "bad_version")
    if ver == 0 and k.usage != UsageSignVerify:
      ver = k.versions.len
    return bundle(c, name, ver, k)
  of "rng":
    let q = readReq(body)
    if not q.haveCount or q.count < 1 or q.count > maxRandom:
      raise bad("bad_request", "count must be from 1 to 128")
    var b: seq[byte]
    try:
      b = c.o.random(c.client, q.count)
    except OpsError as e:
      raise fromOps(e)
    return %*{"value": urlEnc(b)}
  else:
    discard
  let q = readReq(body)
  let k = keyOf(c, name)
  case op
  of "sign":
    var val: seq[byte]
    if not urlDec(q.value, val) or val.len == 0:
      raise bad("bad_request", "value must be base64url")
    if q.alg == "ES256":
      var sig: seq[byte]
      var v2: int
      try:
        (sig, v2) = c.o.sign(c.client, name, ver, val)
      except OpsError as e:
        raise fromOps(e)
      let raw = derToRaw(sig)
      if raw.len != 64:
        raise kerr(500, "InternalServerError", "internal error", "internal_error")
      return %*{"kid": kidOf(c.host, name, v2), "value": urlEnc(raw)}
    if q.alg == macJose(k):
      var mac: seq[byte]
      var v2: int
      try:
        (mac, v2) = c.o.macGenerate(c.client, name, ver, val)
      except OpsError as e:
        raise fromOps(e)
      return %*{"kid": kidOf(c.host, name, v2), "value": urlEnc(mac)}
    raise bad("bad_algorithm", "the algorithm is not supported by this key")
  of "verify":
    var digest, val: seq[byte]
    let ok1 = urlDec(q.digest, digest)
    let ok2 = urlDec(q.value, val)
    if not ok1 or not ok2 or digest.len == 0 or val.len == 0:
      raise bad("bad_request", "digest and value must be base64url")
    var valid = false
    try:
      if q.alg == "ES256":
        if val.len != 64:
          return %*{"value": false}
        # r||s -> DER
        valid = c.o.verifySig(c.client, name, ver, digest, rawToDer(val))
      elif q.alg == macJose(k):
        valid = c.o.macVerify(c.client, name, ver, digest, val)
      else:
        raise bad("bad_algorithm", "the algorithm is not supported by this key")
    except OpsError as e:
      raise fromOps(e)
    return %*{"value": valid}
  of "encrypt", "wrapkey":
    if q.alg notin ["A256GCM", "A256KW"]:
      raise bad("bad_algorithm", "the algorithm is not supported by this key")
    var plain, aad: seq[byte]
    let ok1 = urlDec(q.value, plain)
    let ok2 = urlDec(q.aad, aad)
    if not ok1 or not ok2 or plain.len == 0:
      raise bad("bad_request", "value and aad must be base64url")
    var blob: seq[byte]
    var v2: int
    try:
      (blob, v2) =
        c.o.seal(c.client, name, ver, plain, cast[string](aad), aadBytes, maxPlain)
    except OpsError as e:
      raise fromOps(e)
    result = %*{"kid": kidOf(c.host, name, v2), "value": urlEnc(blob)}
    if aad.len > 0:
      result["aad"] = %q.aad
    return
  of "decrypt", "unwrapkey":
    if q.alg notin ["A256GCM", "A256KW"]:
      raise bad("bad_algorithm", "the algorithm is not supported by this key")
    var blob, aad: seq[byte]
    let ok1 = urlDec(q.value, blob)
    let ok2 = urlDec(q.aad, aad)
    if not ok1 or not ok2:
      raise bad("bad_request", "value and aad must be base64url")
    var plain: seq[byte]
    var v2: int
    var nm: string
    try:
      (plain, nm, v2) = c.o.open(c.client, name, blob, cast[string](aad), aadBytes)
    except OpsError as e:
      raise fromOps(e)
    defer:
      wipe(plain)
    return %*{"kid": kidOf(c.host, name, v2), "value": urlEnc(plain)}
  else:
    raise kerr(500, "InternalServerError", "internal error", "internal_error")

proc serveRest*(r: RestFace, req: HttpRequest, peer: Peer): HttpResponse =
  let f = r.face
  let g = f.current
  let rid = toHex(randomBytes(8))
  if not g.cfg.kmsrestEnabled:
    return HttpResponse(
      status: 404,
      headers: @[
        ("Content-Type", "text/plain; charset=utf-8"),
        ("X-Content-Type-Options", "nosniff"),
      ],
      body: "404 page not found\n",
    )
  template ids(x: HttpResponse): HttpResponse =
    block:
      var rr = x
      rr.addHeader("X-Request-Id", rid)
      rr.addHeader("x-ms-request-id", rid)
      rr

  let now = getTime().toUnix
  let host = req.header("host")
  if req.path == discoveryPath(g) and req.meth == "GET":
    let base = "https://" & host & "/" & g.cfg.kmsrestTenant
    return ids(
      jsonReply(
        200,
        %*{
          "issuer": base & "/v2.0",
          "token_endpoint": base & tokenSuffix,
          "authorization_endpoint": base & "/oauth2/v2.0/authorize",
          "token_endpoint_auth_methods_supported":
            ["client_secret_post", "private_key_jwt"],
          "tenant_region_scope": newJNull(),
        },
        "application/json",
      )
    )

  # who is calling: the certificate, then the credential, and they must agree
  proc bindCred(
      clientName, id: string, certless: bool, why: var string
  ): Option[RestCred] =
    if id notin g.restCreds:
      why = "unknown_credential"
      return none(RestCred)
    let c = g.restCreds[id]
    if certless and not c.noCert:
      why = "unauthenticated"
      return none(RestCred)
    if c.allowFrom.len > 0 and not addrAllowed(c.allowFrom, peer.remoteAddr):
      why = "address_refused"
      return none(RestCred)
    if clientName != "" and clientName != c.client:
      why = "credential_mismatch"
      return none(RestCred)
    why = ""
    some c

  if req.path == tokenPath(g):
    var ev = Event(tlsGroup: peer.tlsGroup, requestId: rid, face: faceName, op: "token")
    template refuseTok(status: int, code, desc, res: string): HttpResponse =
      block:
        ev.result = res
        discard f.auditLog.write(ev)
        ids(oauthError(status, code, desc))

    if req.meth != "POST" or
        not req.header("content-type").startsWith("application/x-www-form-urlencoded"):
      return
        refuseTok(400, "invalid_request", "the request must be a form", "bad_request")
    if req.body.len > 16 shl 10:
      return
        refuseTok(400, "invalid_request", "the request cannot be read", "bad_request")
    let form = formDecode(req.body)
    if form.getOrDefault("grant_type") != "client_credentials":
      return refuseTok(
        400, "unsupported_grant_type", "only client_credentials is supported",
        "unsupported",
      )
    let (clientName, known) = g.identify(peer)
    var certless = false
    if not known:
      if peer.verified:
        return refuseTok(
          401, "invalid_client", "the client is not known to the service",
          "unauthenticated",
        )
      certless = true
      if r.fails.blocked(peer.remoteAddr, now):
        return refuseTok(
          401, "invalid_client", "the client is not known to the service",
          "throttled_auth",
        )
    template failedTok(x: HttpResponse): HttpResponse =
      block:
        if certless:
          r.fails.add(peer.remoteAddr, now)
        x

    var id = form.getOrDefault("client_id")
    let assertion = form.getOrDefault("client_assertion")
    if assertion != "":
      if form.getOrDefault("client_assertion_type") != assertionTy:
        return
          refuseTok(400, "invalid_request", "unsupported assertion type", "bad_request")
      let iss = peekIssuer(assertion)
      if iss.isNone or (id != "" and id != iss.get):
        return failedTok(
          refuseTok(401, "invalid_client", "the credential is not valid", "bad_token")
        )
      id = iss.get
    var why = ""
    let cred = bindCred(clientName, id, certless, why)
    if cred.isNone:
      return
        failedTok(refuseTok(401, "invalid_client", "the credential is not valid", why))
    let c = cred.get
    if assertion != "":
      if c.pub == nil:
        return failedTok(
          refuseTok(401, "invalid_client", "the credential is not valid", "bad_token")
        )
      var cl: Claims
      case verifyJwt(assertion, c.pub, now, g.cfg.kmsrestAudiences, subIssuer, true, cl)
      of jeNone:
        discard
      of jeAudience:
        return failedTok(
          refuseTok(
            401, "invalid_client", "the credential is not valid", "bad_audience"
          )
        )
      of jeSubject:
        return failedTok(
          refuseTok(401, "invalid_client", "the credential is not valid", "bad_subject")
        )
      else:
        return failedTok(
          refuseTok(401, "invalid_client", "the credential is not valid", "bad_token")
        )
    else:
      # both parts are always computed: a client of a certificate (no secret) is answered after the same work as a client with one
      let sum = sha256(cast[seq[byte]](form.getOrDefault("client_secret")))
      if not (ctEqual(sum, c.secretSum) and c.hasSecret):
        return failedTok(
          refuseTok(401, "invalid_client", "the credential is not valid", "bad_secret")
        )
    ev.client = c.client
    if not f.auditLog.healthy and
        not f.auditLog.write(
          Event(requestId: rid, face: faceName, op: "audit-probe", result: "probe")
        ):
      return ids(oauthError(503, "temporarily_unavailable", "audit log unavailable"))
    let (tok, exp) = r.tokens.issue(id, c.stamp, now)
    ev.result = "ok"
    if not f.auditLog.write(ev):
      return ids(oauthError(503, "temporarily_unavailable", "audit log unavailable"))
    let n = int(exp - now)
    var resp = jsonReply(
      200,
      %*{
        "token_type": "Bearer",
        "expires_in": n,
        "ext_expires_in": n,
        "access_token": tok,
      },
      "application/json",
    )
    resp.addHeader("Cache-Control", "no-store")
    return ids(resp)

  # the operations
  var name, verStr: string
  let rt = routeOf(req.path, name, verStr)
  var ev = Event(tlsGroup: peer.tlsGroup, requestId: rid, face: faceName, op: "unknown")
  if rt.isSome:
    ev.op = rt.get[1].op
  template refuse(status: int, code, msg, res: string): HttpResponse =
    block:
      ev.result = res
      discard f.auditLog.write(ev)
      ids(writeError(status, code, msg))

  template challenge(x: HttpResponse): HttpResponse =
    block:
      var rr = x
      rr.addHeader(
        "WWW-Authenticate",
        "Bearer authorization=\"https://" & host & "/" & g.cfg.kmsrestTenant &
          "\", resource=\"" & resource & "\"",
      )
      rr

  let (clientName, known) = g.identify(peer)
  var certless = false
  if not known:
    if peer.verified:
      return challenge(
        refuse(
          401, "Unauthorized", "the client is not known to the service",
          "unauthenticated",
        )
      )
    certless = true
    if r.fails.blocked(peer.remoteAddr, now):
      return refuse(
        429, "Throttled", "too many refused tokens from this address", "throttled_auth"
      )
  template failedCall(x: HttpResponse): HttpResponse =
    block:
      if certless:
        r.fails.add(peer.remoteAddr, now)
      challenge(x)

  let h = req.header("authorization")
  if h.len < 8 or h[0 ..< 7].toLowerAscii != "bearer ":
    return failedCall(
      refuse(
        401, "Unauthorized", "Request is missing a Bearer token.", "unauthenticated"
      )
    )
  let tk = r.tokens.lookup(h[7 .. ^1].strip, now)
  if tk.isNone:
    return failedCall(
      refuse(401, "Unauthorized", "The access token is not valid.", "bad_token")
    )
  let (id, stamp) = tk.get
  if id in g.restCreds and g.restCreds[id].stamp != stamp:
    return failedCall(
      refuse(
        401, "Unauthorized", "The access token is not valid.", "credential_changed"
      )
    )
  var why = ""
  let cred = bindCred(clientName, id, certless, why)
  if cred.isNone:
    return
      failedCall(refuse(401, "Unauthorized", "The access token is not valid.", why))
  ev.client = cred.get.client
  if rt.isNone or req.meth != rt.get[1].meth:
    return refuse(
      404, "NotFound", "the operation is not supported by this service", "unsupported"
    )
  var apiVersion = ""
  for kv in req.query.split('&'):
    if kv.startsWith("api-version="):
      apiVersion = kv["api-version=".len .. ^1]
  if apiVersion == "":
    return refuse(400, "BadParameter", "api-version is required", "bad_request")
  if req.meth == "POST" and req.body.len > maxBody:
    return refuse(
      400, "BadParameter", "the request body is too large or cannot be read",
      "bad_request",
    )
  var ver = 0
  if not parseVersion(verStr, ver):
    return refuse(404, "NotFound", "no such version", "bad_version")
  if not f.auditLog.healthy and
      not f.auditLog.write(
        Event(requestId: rid, face: faceName, op: "audit-probe", result: "probe")
      ):
    return ids(writeError(503, "ServiceUnavailable", "audit log unavailable"))
  let cx = Cx(
    o: Ops(face: "kmsrest", g: g, gate: f.gate),
    client: cred.get.client,
    host: host,
    created: r.created,
    ev: addr ev,
  )
  var outJ: JsonNode
  try:
    outJ = runOp(cx, rt.get[1].op, name, ver, req.body)
  except Kerr as e:
    return refuse(e.status, e.code, e.msg, e.res)
  ev.result = "ok"
  if not f.auditLog.write(ev):
    return ids(writeError(503, "ServiceUnavailable", "audit log unavailable"))
  var resp = jsonReply(200, outJ, "application/json; charset=utf-8")
  resp.addHeader("Cache-Control", "no-store")
  ids(resp)
