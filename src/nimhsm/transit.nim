## The Transit face (docs/specs/transit.md): encrypt, decrypt, rewrap, keys/<name>, and the
## calls that Vault/OpenBao clients make around them. Port of internal/face/transit.
import std/[json, tables, strutils, locks, options, parseutils, algorithm]
import
  ./[
    config, backend, keyops, policy, audit, gate, ecies, crypto, http, b64, util, creds
  ]

type
  Identify* = proc(p: Peer): (string, bool) {.gcsafe.}
  Generation* = ref object
    cfg*: Config
    tokens*: Tokens
    policy*: Policy
    identify*: Identify
    creds*: Table[string, Cred]
    restCreds*: Table[string, RestCred]

  Face* = ref object
    lock: Lock
    gen: Generation
    audit*: AuditLog
    gate*: Gate
    version*: string
    fails*: Failures

const
  faceName = "transit"
  maxContext = 1024

proc newFace*(gen: Generation, audit: AuditLog, gate: Gate, version: string): Face =
  result =
    Face(gen: gen, audit: audit, gate: gate, version: version, fails: newFailures())
  initLock(result.lock)

proc swap*(f: Face, gen: Generation) =
  acquire(f.lock)
  f.gen = gen
  release(f.lock)

proc current*(f: Face): Generation =
  acquire(f.lock)
  result = f.gen
  release(f.lock)

proc reply(status: int, body: string): HttpResponse =
  HttpResponse(
    status: status, headers: @[("Content-Type", "application/json")], body: body & "\n"
  )

proc fail(
    status: int, msg: string, retry: bool, extra: openArray[(string, string)] = []
): HttpResponse =
  result = reply(status, "{\"errors\":[" & goJsonString(msg) & "]}")
  result.addHeader("X-Hsmgate-Retryable", $retry)
  for (k, v) in extra:
    result.addHeader(k, v)

proc safeId(s: string): bool =
  for c in s:
    if not (c in {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-', '_', '.'}):
      return false
  true

proc requestId*(r: HttpRequest): string =
  let id = r.header("x-request-id")
  if id != "" and id.len <= 64 and safeId(id):
    return id
  toHex(randomBytes(8))

proc hasCtl(s: string): bool =
  false

proc jsonField(o: JsonNode, name: string): Option[JsonNode] =
  ## Go's decoder matches a field name exactly, else without regard to case.
  if o.hasKey(name):
    return some o[name]
  for k, v in o.pairs:
    if cmpIgnoreCase(k, name) == 0:
      return some v

proc stringField(o: JsonNode, name: string, ok: var bool): Option[string] =
  let f = jsonField(o, name)
  if f.isNone or f.get.kind == JNull:
    return none(string)
  if f.get.kind != JString:
    ok = false
    return none(string)
  some f.get.getStr

proc nesting(s: string): int =
  ## the deepest nesting of [ and { outside strings: a body that deep is refused before it is parsed
  var depth, best = 0
  var inStr, esc = false
  for ch in s:
    if inStr:
      if esc:
        esc = false
      elif ch == '\\':
        esc = true
      elif ch == '"':
        inStr = false
    elif ch == '"':
      inStr = true
    elif ch == '[' or ch == '{':
      (inc depth; best = max(best, depth))
    elif ch == ']' or ch == '}':
      dec depth
  best

type TokenFail = tuple[status: int, result, msg: string, retry: bool]

proc aadOf(
    g: Generation,
    client, name: string,
    k: Key,
    ctx: Option[string],
    aad: var string,
    msg: var string,
    forbidden: var bool,
) =
  aad = ""
  msg = ""
  forbidden = false
  if k.aad.mode == "fixed":
    if ctx.isSome and ctx.get != "":
      msg = "this key takes no context"
      return
    aad = k.fixedAad(name)
    return
  if ctx.isNone or ctx.get == "":
    msg = "missing context"
    return
  var b: seq[byte]
  let okb = b64decode(ctx.get, b)
  if okb and b.len > maxContext:
    msg = "context is too long"
    return
  if not okb or b.len == 0:
    msg = "failed to base64-decode context"
    return
  let c = cast[string](b)
  if not g.policy.contextOk(client, name, c):
    aad = c
    forbidden = true
    return
  if not contextAllowed(k, c):
    msg = "context not allowed for this key"
    return
  aad = c

proc sealText(g: Generation, k: Key, plain: seq[byte], aad: string): (string, int) =
  let ver = k.versions.len
  let point = pointOf(g.tokens, k.versions[ver - 1])
  let suite =
    case g.cfg.sealSuite
    of "ecies3": ecies3
    of "ecies4": ecies4
    else: ecies2
  let text = ecies.seal(suite, point, plain, cast[seq[byte]](aad))
  ("vault:v" & $ver & ":" & b64encode(cast[seq[byte]](text)), ver)

type OpenResult = enum
  orOk
  orBad

proc openText(
    g: Generation, k: Key, ct: string, aad: string, plain: var seq[byte]
): OpenResult =
  let p = ct.split(':')
  if p.len != 3 or p[0] != "vault" or not p[1].startsWith("v"):
    return orBad
  var n: int
  let num = p[1][1 .. ^1]
  if num.len == 0 or num.len > 9 or parseInt(num, n) != num.len or n < 1 or
      n > MaxVersions or n > k.versions.len:
    return orBad
  var text: seq[byte]
  if not b64decode(p[2], text):
    return orBad
  case openSealed(g.tokens, k.versions[n - 1], cast[string](text), aad, plain)
  of ofNone: orOk
  else: orBad

proc keyInfo(g: Generation, name: string, k: Key): string =
  var vers: seq[(string, string)]
  for i, v in k.versions:
    try:
      let pt = pointOf(g.tokens, v)
      vers.add (
        $(i + 1),
        "{\"fingerprint\":" & goJsonString(fingerprint(pt)) & ",\"public_key\":" &
          goJsonString(b64encode(pt)) & "}",
      )
    except TokenError:
      continue # a version whose key cannot be read is left out of the list
  vers.sort(
    proc(a, b: (string, string)): int =
      cmp(a[0], b[0])
  )
  var keys = "{"
  for i, (n, v) in vers:
    if i > 0:
      keys.add ","
    keys.add goJsonString(n) & ":" & v
  keys.add "}"
  var state = "absent"
  for h in k.versions[^1].holders:
    let st = g.tokens[h.token].state
    if st == "ready" or state == "absent":
      state = st
  "{\"data\":{\"keys\":" & keys & ",\"latest_version\":" & $k.versions.len &
    ",\"min_decryption_version\":1,\"name\":" & goJsonString(name) &
    ",\"supports_decryption\":true,\"supports_derivation\":" & $(
    k.aad.mode == "context"
  ) & ",\"supports_encryption\":true,\"supports_signing\":false,\"token_state\":" &
    goJsonString(state) & ",\"type\":\"ecdh-es-p256\"}}"

proc serve*(f: Face, r: HttpRequest, peer: Peer): HttpResponse =
  let g = f.current
  let prefix = "/v1/" & g.cfg.transitMount & "/"
  let path = r.path
  if path == "/v1/sys/health":
    var version = "hsmgate"
    if f.version != "" and peer.verified:
      version = f.version
    return reply(
      200,
      "{\"initialized\":true,\"sealed\":false,\"standby\":false,\"version\":" &
        goJsonString(version) & "}",
    )
  if path == "/v1/auth/token/lookup-self" or path == "/v1/auth/token/renew-self":
    let (_, known) = g.identify(peer)
    if not known:
      discard f.audit.write(
        Event(
          tlsGroup: peer.tlsGroup,
          requestId: requestId(r),
          face: faceName,
          op: "token-lookup",
          result: "unauthenticated",
        )
      )
      return fail(403, "permission denied", false)
    return reply(
      200,
      "{\"auth\":{\"client_token\":\"hsmgate\",\"lease_duration\":2764800,\"renewable\":false},\"data\":{\"creation_ttl\":0,\"id\":\"hsmgate\",\"policies\":[],\"renewable\":false,\"ttl\":0}}",
    )
  if not path.startsWith(prefix):
    return fail(404, "unsupported path", false)
  let (client, known) = g.identify(peer)
  let rid = requestId(r)
  let parts = path[prefix.len .. ^1].split('/')
  var resp: HttpResponse
  if parts.len != 2:
    resp = fail(404, "unsupported path", false)
    resp.addHeader("X-Request-Id", rid)
    return resp
  let op = parts[0]
  let name = parts[1]
  var ev = Event(
    tlsGroup: peer.tlsGroup,
    requestId: rid,
    client: client,
    face: faceName,
    key: name,
    op: op,
  )
  template withRid(x: HttpResponse): HttpResponse =
    block:
      var rr = x
      rr.addHeader("X-Request-Id", rid)
      rr

  template done(
      status: int, res, msg: string, retry: bool, extra: untyped = []
  ): HttpResponse =
    block:
      ev.result = res
      discard f.audit.write(ev)
      withRid(fail(status, msg, retry, extra))

  if not known:
    ev.client = ""
    ev.key = ""
    ev.op = "unknown"
    return done(403, "unauthenticated", "permission denied", false)
  let ki = g.cfg.findKey(name)
  if ki < 0 or not g.policy.allowed(client, name):
    return done(403, "forbidden", "permission denied", false)
  let key = g.cfg.keys[ki][1]
  let isOp = op in ["encrypt", "decrypt", "rewrap"] and r.meth in ["PUT", "POST"]
  let isKeys = op == "keys" and r.meth == "GET"
  if not isOp and not isKeys:
    return done(404, "unsupported", "unsupported path", false)
  if not f.audit.healthy and
      not f.audit.write(
        Event(requestId: rid, face: faceName, op: "audit-probe", result: "probe")
      ):
    return withRid(fail(503, "audit log unavailable", true, [("Retry-After", "5")]))
  let decision =
    if isKeys:
      g.policy.checkMeta(client, name)
    else:
      g.policy.check(client, name, op)
  case decision
  of dForbidden:
    return done(403, "forbidden", "permission denied", false)
  of dThrottled:
    return done(429, "throttled", "rate limit exceeded", true, [("Retry-After", "5")])
  of dAllow:
    discard
  if not f.gate.take():
    ev.result = "busy"
    discard f.audit.write(ev)
    return withRid(fail(503, "busy", true, [("Retry-After", "2")]))
  defer:
    f.gate.release()
  template succeed(payload: string): HttpResponse =
    block:
      ev.result = "ok"
      if not f.audit.write(ev):
        withRid(fail(503, "audit log unavailable", true, [("Retry-After", "5")]))
      else:
        withRid(reply(200, payload))

  template tokenFail(): HttpResponse =
    block:
      var e = getCurrentException()
      if e of TokenLocked:
        done(503, "locked", "token locked", true)
      elif e of TokenUnavailable:
        done(503, "unavailable", "token unavailable", true)
      else:
        done(503, "unavailable", "internal error", true)

  if isKeys:
    return succeed(keyInfo(g, name, key))
  let maxB = if key.maxBytes == 0: DefaultMaxBytes else: key.maxBytes
  if r.body.len > 4 * maxB + 4096:
    return done(413, "too_large", "request body too large", false)
  var plaintextF, ciphertextF, contextF: Option[string]
  block parseBody:
    var okTypes = true
    var node: JsonNode
    try:
      if nesting(r.body) > 64:
        raise newException(ValueError, "too deep")
      node = parseJson(r.body)
    except CatchableError:
      return done(400, "bad_request", "invalid request body", false)
    if node.kind == JNull:
      break parseBody
    if node.kind != JObject:
      return done(400, "bad_request", "invalid request body", false)
    plaintextF = stringField(node, "plaintext", okTypes)
    ciphertextF = stringField(node, "ciphertext", okTypes)
    contextF = stringField(node, "context", okTypes)
    if not okTypes:
      return done(400, "bad_request", "invalid request body", false)
  var aad, msg: string
  var forbidden: bool
  aadOf(g, client, name, key, contextF, aad, msg, forbidden)
  if key.aad.mode == "context" and isValidUtf8(aad):
    ev.context = aad
  if forbidden:
    return done(403, "forbidden_context", "permission denied", false)
  if msg != "":
    return done(400, "bad_context", msg, false)
  case op
  of "encrypt":
    if plaintextF.isNone:
      return done(400, "bad_request", "missing plaintext", false)
    var plain: seq[byte]
    if not b64decode(plaintextF.get, plain):
      return done(400, "bad_request", "failed to base64-decode plaintext", false)
    if plain.len == 0 or plain.len > maxB:
      return done(400, "bad_request", "invalid plaintext", false)
    try:
      let (ct, ver) = sealText(g, key, plain, aad)
      return succeed(
        "{\"data\":{\"ciphertext\":" & goJsonString(ct) & ",\"key_version\":" & $ver &
          "}}"
      )
    except TokenError:
      return tokenFail()
  else:
    if ciphertextF.isNone:
      return done(400, "bad_request", "missing ciphertext", false)
    let ct = ciphertextF.get
    if ct.len > 3 * maxB + 1024:
      return done(400, "too_large", "ciphertext too large for this key", false)
    var plain: seq[byte]
    try:
      if openText(g, key, ct, aad, plain) != orOk:
        return done(
          400, "invalid_ciphertext",
          "invalid ciphertext: cannot be opened with this key", false,
        )
    except TokenError:
      return tokenFail()
    defer:
      wipe(plain)
    if plain.len > maxB:
      return done(
        400, "too_large",
        "invalid ciphertext: the data is larger than max_bytes of this key", false,
      )
    if op == "decrypt":
      return
        succeed("{\"data\":{\"plaintext\":" & goJsonString(b64encode(plain)) & "}}")
    try:
      let (nct, ver) = sealText(g, key, plain, aad)
      return succeed(
        "{\"data\":{\"ciphertext\":" & goJsonString(nct) & ",\"key_version\":" & $ver &
          "}}"
      )
    except TokenError:
      return tokenFail()

proc tokensNow*(f: Face): Tokens =
  f.current.tokens

proc auditLog*(f: Face): AuditLog =
  f.audit
