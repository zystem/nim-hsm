## hsmgate.yaml, read as hsmgate reads it (docs/configuration.md): strict, checked as a whole.
## Port of internal/config/config.go. An unknown field, a duplicate name or a limit that would
## read as "none" by accident is an error.
import std/[strutils, tables, sets, algorithm, net, os, parseutils, options]
import ./yamltree

type
  ConfigError* = object of CatchableError

  Limits* = object
    maxConcurrent*, queueSeconds*, maxConnections*: int

  Tls* = object
    cert*, key*, clientCa*: string
    requirePostQuantum*: bool

  Token* = object
    name*, typ*: string
    keys*: seq[(string, string)]
    module*, tokenLabel*, tokenSerial*, pinFile*: string

  Replica* = object
    token*, label*: string

  Version* = object
    token*, label*: string
    replicas*: seq[Replica]
    fingerprint*: string

  Aad* = object
    mode*, fixed*: string
    allow*: seq[string]

  Key* = object
    versions*: seq[Version]
    aad*: Aad
    maxBytes*: int
    macHash*: string
    kmsjson*, kmsgrpc*, kmsrest*: bool
    kmsjsonUsage*: string

  SigV4* = object
    accessKeyId*, secretFile*: string
    allowFrom*: seq[string]
    noCert*: bool

  Jwt* = object
    issuer*, publicKeyFile*: string
    allowFrom*: seq[string]
    noCert*: bool

  OAuth* = object
    clientId*, secretFile*, publicKeyFile*: string
    allowFrom*: seq[string]
    noCert*: bool

  Identity* = object
    uri*, sha256*, cn*: string

  Grant* = object
    ops*: seq[string]
    perMinute*, perDay*: int
    contexts*: seq[string]

  Client* = object
    name*: string
    identity*: Identity
    keys*: seq[(string, Grant)]
    sigv4*: Option[SigV4]
    jwt*: Option[Jwt]
    oauth*: Option[OAuth]

  Config* = object
    listen*: string
    tls*: Tls
    sealSuite*: string
    requireFips*: bool
    insecureLoopbackClient*: string
    transitMount*: string
    kmsjsonEnabled*: bool
    kmsjsonRegion*: string
    kmsjsonMacCacheSeconds*: int
    kmsjsonAuditMessagePrefix*: bool
    metricsEnabled*: bool
    metricsDetail*: string
    debugPprof*: bool
    kmsgrpcEnabled*: bool
    kmsgrpcProject*, kmsgrpcLocation*, kmsgrpcKeyRing*, kmsgrpcTokenPath*: string
    kmsgrpcTokenAudiences*, kmsgrpcBearerAudiences*: seq[string]
    kmsgrpcAllowAnyAudience*: bool
    kmsrestEnabled*: bool
    kmsrestTenant*: string
    kmsrestAudiences*: seq[string]
    kmsrestAllowAnyAudience*: bool
    adminSocket*: string
    limits*: Limits
    auditFile*: string
    auditStdout*: bool
    auditMaxSizeMb*, auditMaxFiles*: int
    auditSync*: bool
    auditWriteTimeoutSeconds*: int
    tokens*: seq[Token]
    keys*: seq[(string, Key)]
    clients*: seq[Client]

const
  DefaultMaxBytes* = 8192
  MaxBytesLimit* = 1 shl 20
  MaxRate = 1_000_000
  MaxVersions* = 1000
  idChars = {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '_', '-'}
  UsageKeyAgreement* = "key_agreement"
  UsageEncryptDecrypt* = "encrypt_decrypt"
  UsageSignVerify* = "sign_verify"
  UsageMac* = "generate_verify_mac"

proc bad(msg: string) {.noreturn.} =
  raise newException(ConfigError, msg)

proc bad(line: int, msg: string) {.noreturn.} =
  raise newException(ConfigError, "line " & $line & ": " & msg)

# ---------------------------------------------------------------- reading the tree

proc mapOf(n: Node, typ: string): Node =
  if n.isNull:
    return Node(kind: nkMap, line: n.line)
  if n.kind != nkMap:
    bad(n.line, "cannot unmarshal into config." & typ & ": a mapping is expected")
  n

proc seqOf(n: Node, what: string): seq[Node] =
  if n.isNull:
    return @[]
  if n.kind != nkSeq:
    bad(n.line, "cannot unmarshal into " & what & ": a sequence is expected")
  n.items

proc str(n: Node, what: string): string =
  if n.isNull:
    return ""
  if n.kind != nkScalar:
    bad(n.line, "cannot unmarshal into " & what & ": a scalar is expected")
  n.text

proc boolean(n: Node, what: string): bool =
  if n.isNull:
    return false
  if n.kind == nkScalar and not n.quoted:
    case n.text
    of "true", "True", "TRUE":
      return true
    of "false", "False", "FALSE":
      return false
    else:
      discard
  bad(
    n.line,
    "cannot unmarshal " &
      (if n.kind == nkScalar: "!!str `" & n.text & "`"
      else: "a collection") & " into bool (" & what & ")",
  )

proc scalarInt(t: string): Option[int] =
  var v: int
  try:
    if t.startsWith("0x"):
      return some parseHexInt(t)
    if t.startsWith("0o"):
      return some parseOctInt(t)
    if t.len > 0 and t.parseInt(v) == t.len:
      return some v
  except ValueError:
    return none(int) # a number that does not fit, or is not one
  none(int)

proc integer(n: Node, what: string): int =
  if n.isNull:
    return 0
  if n.kind == nkScalar and not n.quoted:
    let r = scalarInt(n.text.replace("_", ""))
    if r.isSome:
      return r.get
  bad(
    n.line,
    "cannot unmarshal " &
      (if n.kind == nkScalar: "!!str `" & n.text & "`"
      else: "a collection") & " into int (" & what & ")",
  )

proc strList(n: Node, what: string): seq[string] =
  for x in seqOf(n, what):
    result.add str(x, what)

template eachField(n: Node, typ: string, body: untyped) =
  ## `k` is the field name and `v` its node; an unknown name is the caller's `else`.
  for (k {.inject.}, v {.inject.}) in n.pairs:
    body

proc unknown(v: Node, k, typ: string) {.noreturn.} =
  bad(v.line, "field " & k & " not found in type config." & typ)

proc readLimits(n: Node): Limits =
  eachField(mapOf(n, "Limits"), "Limits"):
    case k
    of "max_concurrent":
      result.maxConcurrent = integer(v, k)
    of "queue_seconds":
      result.queueSeconds = integer(v, k)
    of "max_connections":
      result.maxConnections = integer(v, k)
    else:
      unknown(v, k, "Limits")

proc readTls(n: Node): Tls =
  eachField(mapOf(n, "TLS"), "TLS"):
    case k
    of "cert":
      result.cert = str(v, k)
    of "key":
      result.key = str(v, k)
    of "client_ca":
      result.clientCa = str(v, k)
    of "require_post_quantum":
      result.requirePostQuantum = boolean(v, k)
    else:
      unknown(v, k, "TLS")

proc readToken(n: Node): Token =
  eachField(mapOf(n, "Token"), "Token"):
    case k
    of "name":
      result.name = str(v, k)
    of "type":
      result.typ = str(v, k)
    of "keys":
      for (lk, lv) in mapOf(v, "Token").pairs:
        let path = str(lv, "keys") # before the tuple, as for the keys below
        result.keys.add (lk, path)
    of "module":
      result.module = str(v, k)
    of "token_label":
      result.tokenLabel = str(v, k)
    of "token_serial":
      result.tokenSerial = str(v, k)
    of "pin_file":
      result.pinFile = str(v, k)
    else:
      unknown(v, k, "Token")

proc readVersion(n: Node): Version =
  eachField(mapOf(n, "Version"), "Version"):
    case k
    of "token":
      result.token = str(v, k)
    of "label":
      result.label = str(v, k)
    of "fingerprint":
      result.fingerprint = str(v, k)
    of "replicas":
      for r in seqOf(v, "replicas"):
        var rep: Replica
        eachField(mapOf(r, "Replica"), "Replica"):
          case k
          of "token":
            rep.token = str(v, k)
          of "label":
            rep.label = str(v, k)
          else:
            unknown(v, k, "Replica")
        result.replicas.add rep
    else:
      unknown(v, k, "Version")

proc readAad(n: Node): Aad =
  eachField(mapOf(n, "AAD"), "AAD"):
    case k
    of "mode":
      result.mode = str(v, k)
    of "fixed":
      result.fixed = str(v, k)
    of "allow":
      result.allow = strList(v, k)
    else:
      unknown(v, k, "AAD")

proc readKey(n: Node): Key =
  eachField(mapOf(n, "Key"), "Key"):
    case k
    of "versions":
      for x in seqOf(v, k):
        result.versions.add readVersion(x)
    of "aad":
      result.aad = readAad(v)
    of "max_bytes":
      result.maxBytes = integer(v, k)
    of "mac_hash":
      result.macHash = str(v, k)
    of "kmsjson":
      result.kmsjson = boolean(v, k)
    of "kmsgrpc":
      result.kmsgrpc = boolean(v, k)
    of "kmsrest":
      result.kmsrest = boolean(v, k)
    of "kmsjson_usage":
      result.kmsjsonUsage = str(v, k)
    else:
      unknown(v, k, "Key")

proc readSigV4(n: Node): SigV4 =
  eachField(mapOf(n, "SigV4"), "SigV4"):
    case k
    of "access_key_id":
      result.accessKeyId = str(v, k)
    of "secret_file":
      result.secretFile = str(v, k)
    of "allow_from":
      result.allowFrom = strList(v, k)
    of "no_cert":
      result.noCert = boolean(v, k)
    else:
      unknown(v, k, "SigV4")

proc readJwt(n: Node): Jwt =
  eachField(mapOf(n, "JWT"), "JWT"):
    case k
    of "issuer":
      result.issuer = str(v, k)
    of "public_key_file":
      result.publicKeyFile = str(v, k)
    of "allow_from":
      result.allowFrom = strList(v, k)
    of "no_cert":
      result.noCert = boolean(v, k)
    else:
      unknown(v, k, "JWT")

proc readOAuth(n: Node): OAuth =
  eachField(mapOf(n, "OAuth"), "OAuth"):
    case k
    of "client_id":
      result.clientId = str(v, k)
    of "secret_file":
      result.secretFile = str(v, k)
    of "public_key_file":
      result.publicKeyFile = str(v, k)
    of "allow_from":
      result.allowFrom = strList(v, k)
    of "no_cert":
      result.noCert = boolean(v, k)
    else:
      unknown(v, k, "OAuth")

proc readGrant(n: Node): Grant =
  eachField(mapOf(n, "Grant"), "Grant"):
    case k
    of "ops":
      result.ops = strList(v, k)
    of "per_minute":
      result.perMinute = integer(v, k)
    of "per_day":
      result.perDay = integer(v, k)
    of "contexts":
      result.contexts = strList(v, k)
    else:
      unknown(v, k, "Grant")

proc readClient(n: Node): Client =
  eachField(mapOf(n, "Client"), "Client"):
    case k
    of "name":
      result.name = str(v, k)
    of "identity":
      eachField(mapOf(v, "Identity"), "Identity"):
        case k
        of "uri":
          result.identity.uri = str(v, k)
        of "sha256":
          result.identity.sha256 = str(v, k)
        of "cn":
          result.identity.cn = str(v, k)
        else:
          unknown(v, k, "Identity")
    of "keys":
      for (gk, gv) in mapOf(v, "Client").pairs:
        let grant = readGrant(gv)
          # before the tuple: a ConfigError inside a tuple constructor leaks the copy of the name (ARC; found by fuzz/fconfig.nim)
        result.keys.add (gk, grant)
    of "sigv4":
      (if not v.isNull: result.sigv4 = some readSigV4(v))
    of "jwt":
      (if not v.isNull: result.jwt = some readJwt(v))
    of "oauth":
      (if not v.isNull: result.oauth = some readOAuth(v))
    else:
      unknown(v, k, "Client")

proc readConfig(root: Node): Config =
  let c = addr result
  eachField(mapOf(root, "Config"), "Config"):
    case k
    of "listen":
      c.listen = str(v, k)
    of "tls":
      c.tls = readTls(v)
    of "seal_suite":
      c.sealSuite = str(v, k)
    of "require_fips":
      c.requireFips = boolean(v, k)
    of "insecure_loopback_client":
      c.insecureLoopbackClient = str(v, k)
    of "transit":
      eachField(mapOf(v, "Transit"), "Transit"):
        case k
        of "mount":
          c.transitMount = str(v, k)
        else:
          unknown(v, k, "Transit")
    of "kmsjson":
      eachField(mapOf(v, "KMSJSON"), "KMSJSON"):
        case k
        of "enabled":
          c.kmsjsonEnabled = boolean(v, k)
        of "region":
          c.kmsjsonRegion = str(v, k)
        of "mac_cache_seconds":
          c.kmsjsonMacCacheSeconds = integer(v, k)
        of "audit_message_prefix":
          c.kmsjsonAuditMessagePrefix = boolean(v, k)
        else:
          unknown(v, k, "KMSJSON")
    of "metrics":
      eachField(mapOf(v, "Metrics"), "Metrics"):
        case k
        of "enabled":
          c.metricsEnabled = boolean(v, k)
        of "detail":
          c.metricsDetail = str(v, k)
        else:
          unknown(v, k, "Metrics")
    of "debug":
      eachField(mapOf(v, "Debug"), "Debug"):
        case k
        of "pprof":
          c.debugPprof = boolean(v, k)
        else:
          unknown(v, k, "Debug")
    of "kmsgrpc":
      eachField(mapOf(v, "KMSGRPC"), "KMSGRPC"):
        case k
        of "enabled":
          c.kmsgrpcEnabled = boolean(v, k)
        of "project":
          c.kmsgrpcProject = str(v, k)
        of "location":
          c.kmsgrpcLocation = str(v, k)
        of "key_ring":
          c.kmsgrpcKeyRing = str(v, k)
        of "token_path":
          c.kmsgrpcTokenPath = str(v, k)
        of "token_audiences":
          c.kmsgrpcTokenAudiences = strList(v, k)
        of "bearer_audiences":
          c.kmsgrpcBearerAudiences = strList(v, k)
        of "allow_any_audience":
          c.kmsgrpcAllowAnyAudience = boolean(v, k)
        else:
          unknown(v, k, "KMSGRPC")
    of "kmsrest":
      eachField(mapOf(v, "KMSRest"), "KMSRest"):
        case k
        of "enabled":
          c.kmsrestEnabled = boolean(v, k)
        of "tenant":
          c.kmsrestTenant = str(v, k)
        of "audiences":
          c.kmsrestAudiences = strList(v, k)
        of "allow_any_audience":
          c.kmsrestAllowAnyAudience = boolean(v, k)
        else:
          unknown(v, k, "KMSRest")
    of "admin_socket":
      c.adminSocket = str(v, k)
    of "limits":
      c.limits = readLimits(v)
    of "audit":
      eachField(mapOf(v, "Audit"), "Audit"):
        case k
        of "file":
          c.auditFile = str(v, k)
        of "stdout":
          c.auditStdout = boolean(v, k)
        of "max_size_mb":
          c.auditMaxSizeMb = integer(v, k)
        of "max_files":
          c.auditMaxFiles = integer(v, k)
        of "sync":
          c.auditSync = boolean(v, k)
        of "write_timeout_seconds":
          c.auditWriteTimeoutSeconds = integer(v, k)
        else:
          unknown(v, k, "Audit")
    of "tokens":
      for x in seqOf(v, k):
        c.tokens.add readToken(x)
    of "keys":
      for (kn, kv) in mapOf(v, "Config").pairs:
        let key = readKey(kv) # before the tuple, as above
        c.keys.add (kn, key)
    of "clients":
      for x in seqOf(v, k):
        c.clients.add readClient(x)
    else:
      unknown(v, k, "Config")

# ---------------------------------------------------------------- accessors

proc findKey*(c: Config, name: string): int =
  for i, (n, _) in c.keys:
    if n == name:
      return i
  -1

proc usage*(k: Key): string =
  (if k.kmsjsonUsage == "": UsageKeyAgreement else: k.kmsjsonUsage)

proc onAnyFace*(k: Key): bool =
  k.kmsjson or k.kmsgrpc or k.kmsrest

proc macBits*(k: Key): int =
  case k.macHash
  of "sha384": 384
  of "sha512": 512
  else: 256

proc fixedAad*(k: Key, name: string): string =
  if k.aad.fixed != "":
    k.aad.fixed
  else:
    "openbao/seal/v1|" & name

proc holders*(v: Version): seq[Replica] =
  @[Replica(token: v.token, label: v.label)] & v.replicas

proc noCertCredential*(c: Client): bool =
  (c.sigv4.isSome and c.sigv4.get.noCert) or (c.jwt.isSome and c.jwt.get.noCert) or
    (c.oauth.isSome and c.oauth.get.noCert)

proc certOptional*(c: Config): bool =
  for cl in c.clients:
    if cl.noCertCredential:
      return true

proc isHex(s: string, n = 0): bool =
  if n > 0 and s.len != n:
    return false
  if s.len == 0 or s.len mod 2 != 0:
    return false
  for ch in s:
    if ch notin HexDigits:
      return false
  true

proc checkAllowFrom(list: seq[string]) =
  for a in list:
    var addrPart = a
    let slash = a.find('/')
    if slash >= 0:
      addrPart = a[0 ..< slash]
      var bits: int
      let tail = a[slash + 1 .. ^1]
      if tail.len == 0 or parseInt(tail, bits) != tail.len:
        bad("allow_from: \"" & a & "\" is not an address or a CIDR block")
    try:
      discard parseIpAddress(addrPart)
    except ValueError:
      bad("allow_from: \"" & a & "\" is not an address or a CIDR block")

proc checkAudiences(list: seq[string]) =
  if list.len > 20:
    bad("at most 20 values")
  var seen = initHashSet[string]()
  for a in list:
    var badChar = false
    for ch in a:
      if ch < ' ' or ch == '\x7f' or ch == ' ':
        badChar = true
    if a == "" or a.len > 500 or a.strip != a or badChar:
      bad(
        "\"" & a &
          "\" is not an audience (1 to 500 characters, no spaces or control characters)"
      )
    if a in seen:
      bad("\"" & a & "\" is listed twice")
    seen.incl a

proc physicalKey(c: Config, tokenName, label: string): string =
  for t in c.tokens:
    if t.name != tokenName:
      continue
    var r = ""
    for (l, v) in t.keys:
      if l == label:
        r = v
    if t.typ == "soft":
      return "file:" & normalizedPath(r)
    return
      "p11:" & t.module & "|" & t.tokenLabel & "|" & t.tokenSerial & "|" & r.toLowerAscii
  "unknown:" & tokenName & "/" & label

proc dupCheck(names: seq[string], what: string) =
  discard

# ---------------------------------------------------------------- validation

proc validateKmsjson(c: var Config) =
  if c.kmsjsonRegion == "":
    c.kmsjsonRegion = "local"
  if c.kmsjsonMacCacheSeconds < 0 or c.kmsjsonMacCacheSeconds > 3600:
    bad("kmsjson.mac_cache_seconds must be 0 to 3600")
  for r in c.kmsjsonRegion:
    if not (r in {'a' .. 'z', '0' .. '9', '-'}):
      bad("kmsjson.region must be lowercase letters, digits and dashes")
  for i in 0 ..< c.keys.len:
    let name = c.keys[i][0]
    var k = c.keys[i][1]
    if k.onAnyFace:
      if name.len == 0 or name.len > 128 or
          name.strip(chars = idChars + {'.'}, leading = true, trailing = true).len != 0:
        bad(
          "key " & name &
            ": a key exposed on a key-service face is named with 1 to 128 letters, digits, dots, dashes and underscores"
        )
      if k.versions.len > MaxVersions:
        bad(
          "key " & name & ": a key exposed on a key-service face has at most " &
            $MaxVersions & " versions"
        )
    if k.kmsjsonUsage != "" and not k.onAnyFace:
      bad("key " & name & ": kmsjson_usage needs kmsjson: true (or kmsgrpc, kmsrest)")
    case k.kmsjsonUsage
    of "", UsageKeyAgreement:
      if k.onAnyFace and k.aad.mode != "fixed":
        bad(
          "key " & name &
            ": kmsjson key agreement needs aad mode fixed (DeriveSharedSecret has no context, so a key in context mode would lose the isolation of its contexts); use kmsjson_usage: encrypt_decrypt for a key with contexts"
        )
    of UsageEncryptDecrypt, UsageSignVerify, UsageMac:
      discard
    else:
      bad(
        "key " & name &
          ": kmsjson_usage must be key_agreement, encrypt_decrypt, sign_verify or generate_verify_mac"
      )
    case k.macHash
    of "":
      k.macHash = "sha256"
    of "sha256", "sha384", "sha512":
      discard
    else:
      bad("key " & name & ": mac_hash must be sha256, sha384 or sha512")
    if k.macHash != "sha256" and k.usage != UsageMac:
      bad(
        "key " & name & ": mac_hash is for a key with kmsjson_usage generate_verify_mac"
      )
    c.keys[i][1] = k
  # distinct keys
  var inUse = false
  for (_, k) in c.keys:
    inUse = inUse or k.onAnyFace
  if c.kmsjsonEnabled or c.kmsgrpcEnabled or c.kmsrestEnabled or inUse:
    var owner = initTable[string, string]()
    var names: seq[string]
    for (n, _) in c.keys:
      names.add n
    names.sort()
    proc claim(owner: var Table[string, string], id, name: string) =
      if id in owner and owner[id] != name:
        bad(
          "keys " & owner[id] & " and " & name & " rest on the same private key (" &
            id.replace("fp:", "") &
            "): with the KMS-JSON face in use every key needs a private key of its own, or a derive on one name computes what is sealed, signed or authenticated under the other"
        )
      owner[id] = name

    for name in names:
      for v in c.keys[c.findKey(name)][1].versions:
        for h in v.holders:
          claim(owner, c.physicalKey(h.token, h.label), name)
        if v.fingerprint != "":
          claim(owner, "fp:" & v.fingerprint.toLowerAscii, name)
  var akids = initTable[string, string]()
  for cl in c.clients:
    var derives = false
    for (key, g) in cl.keys:
      let k = c.keys[c.findKey(key)][1]
      for op in g.ops:
        if (op == "sign" or op == "verify") and
            not (k.onAnyFace and k.usage == UsageSignVerify):
          bad(
            "client " & cl.name & " key " & key & ": the right " & op &
              " needs kmsjson: true and the usage sign_verify on the key"
          )
        if k.onAnyFace and k.usage == UsageSignVerify and op != "sign" and op != "verify":
          bad(
            "client " & cl.name & " key " & key &
              ": a key with the usage sign_verify has the rights sign and verify only, not " &
              op
          )
        if (op == "generate_mac" or op == "verify_mac") and
            not (k.onAnyFace and k.usage == UsageMac):
          bad(
            "client " & cl.name & " key " & key & ": the right " & op &
              " needs kmsjson: true and the usage generate_verify_mac on the key"
          )
        if k.onAnyFace and k.usage == UsageMac and op != "generate_mac" and
            op != "verify_mac":
          bad(
            "client " & cl.name & " key " & key &
              ": a key with the usage generate_verify_mac has the rights generate_mac and verify_mac only, not " &
              op
          )
        if op == "derive":
          derives = true
          if not k.kmsjson or k.usage != UsageKeyAgreement:
            bad(
              "client " & cl.name & " key " & key &
                ": the right derive needs kmsjson: true and the usage key_agreement on the key"
            )
    if cl.sigv4.isSome:
      let a = cl.sigv4.get
      if a.accessKeyId.len < 16 or a.accessKeyId.len > 128 or
          a.accessKeyId.strip(chars = {'A' .. 'Z', 'a' .. 'z', '0' .. '9'}).len != 0:
        bad(
          "client " & cl.name &
            ": sigv4.access_key_id must be 16 to 128 letters and digits"
        )
      if a.secretFile == "":
        bad("client " & cl.name & ": sigv4.secret_file is required")
      if a.accessKeyId in akids:
        bad(
          "clients " & akids[a.accessKeyId] & " and " & cl.name &
            " have the same sigv4.access_key_id"
        )
      akids[a.accessKeyId] = cl.name
    if derives and cl.sigv4.isNone:
      bad("client " & cl.name & ": derive needs a sigv4 credential")
    if cl.sigv4.isSome:
      let a = cl.sigv4.get
      try:
        checkAllowFrom(a.allowFrom)
      except ConfigError as e:
        bad("client " & cl.name & ": sigv4." & e.msg)
      if a.noCert:
        if a.allowFrom.len == 0:
          bad(
            "client " & cl.name &
              ": sigv4.no_cert needs sigv4.allow_from (a client without a certificate is held to listed addresses)"
          )
        for (key, g) in cl.keys:
          let k = c.keys[c.findKey(key)][1]
          if not k.kmsjson or k.usage == UsageKeyAgreement:
            bad(
              "client " & cl.name & " key " & key &
                ": a client without a certificate may use keys with kmsjson_usage encrypt_decrypt, sign_verify or generate_verify_mac, not key_agreement"
            )
          for op in g.ops:
            if op == "derive" or op == "rewrap":
              bad(
                "client " & cl.name & " key " & key &
                  ": a client without a certificate may not have the right " & op
              )
      if not c.kmsjsonEnabled:
        bad(
          "client " & cl.name & " has a sigv4 credential but kmsjson.enabled is false"
        )
  if c.kmsjsonEnabled:
    var any = false
    for (_, k) in c.keys:
      any = any or k.kmsjson
    if not any:
      bad("kmsjson.enabled but no key has kmsjson: true")

proc validateKmsgrpc(c: var Config) =
  if c.kmsgrpcProject == "":
    c.kmsgrpcProject = "hsmgate"
  if c.kmsgrpcLocation == "":
    c.kmsgrpcLocation = "global"
  if c.kmsgrpcKeyRing == "":
    c.kmsgrpcKeyRing = "main"
  if c.kmsgrpcTokenPath == "":
    c.kmsgrpcTokenPath = "/oauth2/token"
  for (what, list) in [
    ("kmsgrpc.token_audiences", c.kmsgrpcTokenAudiences),
    ("kmsgrpc.bearer_audiences", c.kmsgrpcBearerAudiences),
    ("kmsrest.audiences", c.kmsrestAudiences),
  ]:
    try:
      checkAudiences(list)
    except ConfigError as e:
      bad(what & ": " & e.msg)
  for (what, v) in [
    ("project", c.kmsgrpcProject),
    ("location", c.kmsgrpcLocation),
    ("key_ring", c.kmsgrpcKeyRing),
  ]:
    if v.len > 63 or v.strip(chars = idChars).len != 0:
      bad(
        "kmsgrpc." & what & " must be 1 to 63 letters, digits, dashes and underscores"
      )
  let tp = c.kmsgrpcTokenPath
  if not tp.startsWith("/") or tp.len < 2 or tp.len > 100 or tp.contains(
    {' ', '?', '#'}
  ) or tp == "/v1" or tp.startsWith("/v1/"):
    bad("kmsgrpc.token_path must be a path such as /oauth2/token (not under /v1)")
  var any = false
  for (name, k) in c.keys:
    if k.kmsgrpc:
      any = true
      if k.usage == UsageKeyAgreement:
        bad(
          "key " & name &
            ": kmsgrpc needs kmsjson_usage encrypt_decrypt, sign_verify or generate_verify_mac (that face has no key agreement)"
        )
  if c.kmsgrpcEnabled and not any:
    bad("kmsgrpc.enabled but no key has kmsgrpc: true")
  var issuers = initTable[string, string]()
  for cl in c.clients:
    if cl.jwt.isNone:
      continue
    let j = cl.jwt.get
    if not c.kmsgrpcEnabled:
      bad("client " & cl.name & " has a jwt credential but kmsgrpc.enabled is false")
    if j.issuer.len < 3 or j.issuer.len > 200 or
        j.issuer.strip(chars = idChars + {'@', '.'}).len != 0:
      bad(
        "client " & cl.name & ": jwt.issuer must be 3 to 200 letters, digits and @ . - _"
      )
    if j.publicKeyFile == "":
      bad("client " & cl.name & ": jwt.public_key_file is required")
    if j.issuer in issuers:
      bad(
        "clients " & issuers[j.issuer] & " and " & cl.name & " have the same jwt.issuer"
      )
    issuers[j.issuer] = cl.name
    try:
      checkAllowFrom(j.allowFrom)
    except ConfigError as e:
      bad("client " & cl.name & ": jwt." & e.msg)
    if j.noCert:
      if j.allowFrom.len == 0:
        bad(
          "client " & cl.name &
            ": jwt.no_cert needs jwt.allow_from (a client without a certificate is held to listed addresses)"
        )
      for (key, g) in cl.keys:
        let k = c.keys[c.findKey(key)][1]
        if not k.kmsgrpc or k.usage == UsageKeyAgreement:
          bad(
            "client " & cl.name & " key " & key &
              ": a client without a certificate may use only keys that are on the gRPC face"
          )
        for op in g.ops:
          if op == "derive" or op == "rewrap":
            bad(
              "client " & cl.name & " key " & key &
                ": a client without a certificate may not have the right " & op
            )
  if issuers.len > 0 and not c.kmsgrpcAllowAnyAudience:
    var missing: seq[string]
    if c.kmsgrpcTokenAudiences.len == 0:
      missing.add "kmsgrpc.token_audiences"
    if c.kmsgrpcBearerAudiences.len == 0:
      missing.add "kmsgrpc.bearer_audiences"
    if missing.len > 0:
      bad(
        "a client has a jwt credential: set " & missing.join(" and ") &
          " (the values of \"aud\" that its JWT may carry), or kmsgrpc.allow_any_audience: true to take a JWT whatever it was signed for"
      )

proc validateKmsrest(c: var Config) =
  if c.kmsrestTenant == "":
    c.kmsrestTenant = "hsmgate"
  if c.kmsrestTenant.len > 63 or c.kmsrestTenant.strip(chars = idChars + {'.'}).len != 0:
    bad("kmsrest.tenant must be 1 to 63 letters, digits, dots, dashes and underscores")
  var any = false
  for (name, k) in c.keys:
    if k.kmsrest:
      any = true
      if k.usage == UsageKeyAgreement:
        bad(
          "key " & name &
            ": kmsrest needs kmsjson_usage encrypt_decrypt, sign_verify or generate_verify_mac (that face has no key agreement)"
        )
  if c.kmsrestEnabled and not any:
    bad("kmsrest.enabled but no key has kmsrest: true")
  var ids = initTable[string, string]()
  for cl in c.clients:
    if cl.oauth.isNone:
      continue
    let o = cl.oauth.get
    if not c.kmsrestEnabled:
      bad("client " & cl.name & " has an oauth credential but kmsrest.enabled is false")
    if o.clientId.len < 3 or o.clientId.len > 100 or
        o.clientId.strip(chars = idChars + {'@', '.'}).len != 0:
      bad(
        "client " & cl.name &
          ": oauth.client_id must be 3 to 100 letters, digits and @ . - _"
      )
    if (o.secretFile == "") == (o.publicKeyFile == ""):
      bad(
        "client " & cl.name &
          ": oauth needs exactly one of secret_file and public_key_file"
      )
    if o.clientId in ids:
      bad(
        "clients " & ids[o.clientId] & " and " & cl.name &
          " have the same oauth.client_id"
      )
    ids[o.clientId] = cl.name
    try:
      checkAllowFrom(o.allowFrom)
    except ConfigError as e:
      bad("client " & cl.name & ": oauth." & e.msg)
    if o.noCert:
      if o.allowFrom.len == 0:
        bad(
          "client " & cl.name &
            ": oauth.no_cert needs oauth.allow_from (a client without a certificate is held to listed addresses)"
        )
      for (key, g) in cl.keys:
        let k = c.keys[c.findKey(key)][1]
        if not k.kmsrest or k.usage == UsageKeyAgreement:
          bad(
            "client " & cl.name & " key " & key &
              ": a client without a certificate may use only keys that are on the REST face"
          )
        for op in g.ops:
          if op == "derive" or op == "rewrap":
            bad(
              "client " & cl.name & " key " & key &
                ": a client without a certificate may not have the right " & op
            )
  if c.kmsrestAudiences.len == 0 and not c.kmsrestAllowAnyAudience:
    for cl in c.clients:
      if cl.oauth.isSome and cl.oauth.get.publicKeyFile != "":
        bad(
          "client " & cl.name &
            " proves itself with a key: set kmsrest.audiences (the values of \"aud\" that its assertion may carry: the token endpoint), or kmsrest.allow_any_audience: true to take an assertion whatever it was signed for"
        )

proc uncheckedAudiences*(c: Config): seq[string] =
  var jwt, key = false
  for cl in c.clients:
    jwt = jwt or cl.jwt.isSome
    key = key or (cl.oauth.isSome and cl.oauth.get.publicKeyFile != "")
  if jwt:
    if c.kmsgrpcTokenAudiences.len == 0:
      result.add "kmsgrpc.token_audiences"
    if c.kmsgrpcBearerAudiences.len == 0:
      result.add "kmsgrpc.bearer_audiences"
  if key and c.kmsrestAudiences.len == 0:
    result.add "kmsrest.audiences"

proc validate*(c: var Config) =
  if c.transitMount == "":
    c.transitMount = "transit"
  let l = c.limits
  if l.maxConcurrent < 0 or l.queueSeconds < 0 or l.maxConcurrent > 1024 or
      l.queueSeconds > 60 or l.maxConnections < 0 or l.maxConnections > 65535:
    bad(
      "limits: max_concurrent 0..1024, queue_seconds 0..60 and max_connections 0..65535"
    )
  if c.auditMaxSizeMb < 0 or c.auditMaxFiles < 0 or c.auditMaxSizeMb > 1 shl 20 or
      c.auditMaxFiles > 1000:
    bad("audit: max_size_mb 0..1048576 and max_files 0..1000")
  if c.auditWriteTimeoutSeconds < 0 or c.auditWriteTimeoutSeconds > 600:
    bad("audit.write_timeout_seconds: 0..600 (0 means 10)")
  if (c.auditMaxSizeMb > 0 or c.auditMaxFiles > 0) and c.auditFile == "":
    bad("audit.max_size_mb and audit.max_files need audit.file")
  if c.auditSync and c.auditFile == "":
    bad("audit.sync needs audit.file")
  if c.auditMaxSizeMb > 0 and c.auditMaxFiles == 0:
    c.auditMaxFiles = 5
  case c.metricsDetail
  of "":
    c.metricsDetail = "basic"
  of "basic", "full":
    discard
  else:
    bad("metrics.detail must be basic or full")
  if c.metricsEnabled and c.adminSocket == "":
    bad(
      "metrics.enabled needs admin_socket (the metrics are served on it, not on the network)"
    )
  if c.sealSuite == "":
    c.sealSuite = "ecies2"
  if c.sealSuite notin ["ecies2", "ecies3", "ecies4"]:
    bad("seal_suite must be one of ecies2, ecies3, ecies4")
  if c.requireFips:
    bad(
      "require_fips: nim-hsm has no FIPS 140-3 module and makes no FIPS claim (docs/compliance.md); it never starts as if it had one"
    )
  if c.tls.requirePostQuantum and c.insecureLoopbackClient != "":
    bad(
      "tls.require_post_quantum: insecure_loopback_client serves plain HTTP, which has no key exchange to require"
    )
  if c.debugPprof and c.adminSocket == "":
    bad(
      "debug.pprof needs admin_socket (the profiles are served on it, not on the network)"
    )
  var tokens = initTable[string, Token]()
  for t in c.tokens:
    if t.name == "" or (t.typ != "soft" and t.typ != "pkcs11"):
      bad("token \"" & t.name & "\": type must be soft or pkcs11")
    if t.name in tokens:
      bad("token \"" & t.name & "\" is defined twice")
    if t.typ == "pkcs11":
      if t.module == "":
        bad("token \"" & t.name & "\": module is required")
      for (label, id) in t.keys:
        if not isHex(id):
          bad(
            "token " & t.name & " key " & label &
              ": the CKA_ID must be hex and not empty"
          )
    if t.typ == "pkcs11" and t.pinFile != "" and t.tokenSerial == "":
      bad(
        "token " & t.name & ": pin_file needs token_serial (`pkcs11-tool --module " &
          t.module & " -L` shows it as \"serial num\")"
      )
    tokens[t.name] = t
  block oneNamePerModule:
    var names = initHashSet[string]()
    var bare = ""
    for t in c.tokens:
      if t.typ == "pkcs11":
        names.incl t.module
        if '/' notin t.module:
          bare = t.module
    if bare != "" and names.len > 1:
      bad(
        "module \"" & bare &
          "\" is a bare name beside other modules: give every pkcs11 token the full path of its module"
      )
  var keyNames = initHashSet[string]()
  for (name, k) in c.keys:
    keyNames.incl name
    if k.versions.len == 0:
      bad("key " & name & ": no versions")
    if k.maxBytes < 0 or k.maxBytes > MaxBytesLimit:
      bad("key " & name & ": max_bytes must be 0.." & $MaxBytesLimit)
    for i, v in k.versions:
      if v.fingerprint != "" and not isHex(v.fingerprint, 64):
        bad(
          "key " & name & " version " & $(i + 1) & ": fingerprint must be 64 hex digits"
        )
      for h in v.holders:
        if h.token notin tokens:
          bad(
            "key " & name & " version " & $(i + 1) & ": unknown token \"" & h.token &
              "\""
          )
        var has = false
        for (l, _) in tokens[h.token].keys:
          if l == h.label:
            has = true
        if not has:
          bad(
            "key " & name & " version " & $(i + 1) & ": token " & h.token &
              " has no key \"" & h.label & "\""
          )
    case k.aad.mode
    of "fixed":
      discard
    of "context":
      if k.aad.allow.len == 0:
        bad("key " & name & ": aad mode context needs allow patterns")
      for a in k.aad.allow:
        if a == "":
          bad("key " & name & ": an empty allow pattern would allow every context")
    else:
      bad("key " & name & ": aad mode must be fixed or context")
  var names = initHashSet[string]()
  var idents = initTable[string, string]()
  for cl in c.clients:
    if cl.name == "":
      bad("a client has no name")
    if cl.name in names:
      bad("client \"" & cl.name & "\" is defined twice")
    names.incl cl.name
    let id = cl.identity
    var setN = 0
    var ident = ""
    if id.uri != "":
      inc setN
      ident = "uri:" & id.uri
      let colon = id.uri.find(':')
      if colon <= 0:
        bad("client " & cl.name & ": identity.uri is not a URI")
    if id.sha256 != "":
      inc setN
      ident = "sha256:" & id.sha256.toLowerAscii
      if not isHex(id.sha256, 64):
        bad("client " & cl.name & ": identity.sha256 must be 64 hex digits")
    if id.cn != "":
      inc setN
      ident = "cn:" & id.cn
    let certless = setN == 0 and cl.noCertCredential
    if setN != 1 and not certless:
      bad(
        "client " & cl.name &
          ": exactly one of identity.uri, identity.sha256, identity.cn is required (several would be an OR)"
      )
    if ident != "":
      if ident in idents:
        bad("clients " & idents[ident] & " and " & cl.name & " have the same identity")
      idents[ident] = cl.name
    for (key, g) in cl.keys:
      if key notin keyNames:
        bad("client " & cl.name & ": unknown key \"" & key & "\"")
      if g.perMinute < 0 or g.perDay < 0 or g.perMinute > MaxRate or g.perDay > MaxRate:
        bad(
          "client " & cl.name & " key " & key & ": per_minute and per_day must be 0.." &
            $MaxRate & " (0 is no limit)"
        )
      for op in g.ops:
        if op notin [
          "encrypt", "decrypt", "rewrap", "derive", "sign", "verify", "generate_mac",
          "verify_mac",
        ]:
          bad("client " & cl.name & " key " & key & ": unknown op \"" & op & "\"")
      if g.contexts.len > 0 and c.keys[c.findKey(key)][1].aad.mode != "context":
        bad(
          "client " & cl.name & " key " & key &
            ": contexts only apply to a key in context mode"
        )
      for x in g.contexts:
        if x == "":
          bad(
            "client " & cl.name & " key " & key &
              ": an empty context prefix would allow every context"
          )
  validateKmsjson(c)
  validateKmsgrpc(c)
  validateKmsrest(c)

proc parseConfig*(raw: string): Config =
  var tree: Node
  try:
    tree = parseYaml(raw)
  except YamlError as e:
    raise newException(ConfigError, e.msg)
  result = readConfig(tree)
  validate(result)

proc loadConfig*(path: string): Config =
  parseConfig(readFile(path))
