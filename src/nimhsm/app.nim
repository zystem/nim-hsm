## Putting the parts together: tokens, policy, audit, gate, the Transit face; start, check, reload.
import std/[tables, algorithm, strutils, os, posix]
import
  ./[
    config, backend, keyops, policy, audit, gate, transit, ecies, server, creds,
    pkcs11tok, util, metrics, jwt, kmsrest,
  ]

# set by -d:nimhsmVersion=0.1.0 -d:nimhsmCommit=<sha> in a release build (tools/release/release.py build); a build that was not made for a release says dev / unknown
const ProgramVersion* {.strdefine: "nimhsmVersion".} = "dev"
const ProgramCommit* {.strdefine: "nimhsmCommit".} = "unknown"

type App* = ref object
  cfg*: Config
  gen*: Generation
  audit*: AuditLog
  face*: Face
  server*: Server
  metrics*: Registry

proc readPin(path: string): seq[byte] =
  var t = readSecretFile(path, 256)
  while t.len > 0 and t[^1] in {'\n', '\r'}:
    t.setLen t.len - 1
  for c in t:
    result.add byte(c)
    # a copy, not a cast: t is wiped and freed here
  wipe(t)

proc unlockFromFile(t: Pkcs11Token, name, path: string) =
  ## The PIN of a pin_file is tried once, now or when the token is first there; the service starts either way and says why.
  try:
    var p = readPin(path)
    wipe(p) # a file that cannot be read is said at the start, not when the card arrives
  except CatchableError as e:
    stderr.writeLine "nimhsm: token " & name & " stays locked: " & e.msg
    return
  let (waiting, why) = t.unlockFrom(
    proc(): seq[byte] {.gcsafe.} =
      readPin(path),
    proc(e: string) {.gcsafe.} =
      if e != "":
        stderr.writeLine "nimhsm: token " & name & " stays locked: " & e
      else:
        stderr.writeLine "nimhsm: token " & name &
          " is there now and was unlocked with its pin_file"
    ,
  )
  if waiting:
    stderr.writeLine "nimhsm: token " & name &
      ": its pin_file waits and will be tried when the token can be used: " & why
  elif why != "":
    stderr.writeLine "nimhsm: token " & name & " stays locked: " & why

proc buildTokens*(cfg: Config, sendPin = false, old: Tokens = Tokens()): Tokens =
  ## sendPin false (`check`): a pin_file is read at most, never sent. `old`: the tokens of the generation that runs, which a
  ## reload keeps (the session, the login and the PIN are theirs) with a new map of labels.
  for t in cfg.tokens:
    case t.typ
    of "soft":
      result[t.name] = newSoftToken(t.name, t.keys)
    of "pkcs11":
      let pc = Pkcs11Config(
        module: t.module,
        tokenLabel: t.tokenLabel,
        tokenSerial: t.tokenSerial,
        keys: t.keys,
      )
      if t.name in old and old[t.name] of Pkcs11Token and
          Pkcs11Token(old[t.name]).sameToken(pc):
        result[t.name] = Pkcs11Token(old[t.name]).view(t.keys)
        continue
      var m: Module
      try:
        m = realModule(t.module)
        m.initialize()
      except CatchableError as e:
        raise newException(TokenError, "token " & t.name & ": " & e.msg)
      let tok = newPkcs11Token(t.name, pc, m, libraryOfModule(t.module))
      result[t.name] = tok
      if t.pinFile != "":
        if sendPin:
          unlockFromFile(tok, t.name, t.pinFile)
        else:
          try:
            var p = readPin(t.pinFile)
            wipe(p)
            stderr.writeLine "nimhsm: token " & t.name &
              ": its pin_file can be read; the PIN was not tried"
          except CatchableError as e:
            stderr.writeLine "nimhsm: warning: token " & t.name & " would stay locked: " &
              e.msg
    else:
      raise newException(TokenError, "token " & t.name & ": unknown type")

proc describe*(cfg: Config, toks: Tokens): seq[string] =
  var names: seq[string]
  for (n, _) in cfg.keys:
    names.add n
  names.sort()
  for name in names:
    let k = cfg.keys[cfg.findKey(name)][1]
    for i, v in k.versions:
      for j, h in v.holders:
        var fp: string
        let st = toks[h.token].state
        try:
          fp = fingerprint(toks[h.token].point(h.label))
        except CatchableError:
          fp = "(unreadable)"
        let role = if j > 0: "replica" else: "primary"
        let pin =
          if v.fingerprint != "":
            " pinned=" & v.fingerprint
          else:
            ""
        result.add "key " & name & " v" & $(i + 1) & " " & role & " token=" & h.token &
          " state=" & st & " fingerprint=" & fp & pin

proc newGeneration*(
    cfg: Config, counters: Counters = nil, old: Tokens = Tokens()
): Generation =
  let toks = buildTokens(cfg, sendPin = true, old = old)
  Generation(
    cfg: cfg,
    tokens: toks,
    policy: newPolicy(cfg, counters),
    identify: identityOf(cfg),
    creds: loadSigv4Creds(cfg),
    restCreds: loadRestCreds(cfg),
  )

proc restartOnly*(a, b: Config): string =
  ## A reload that changes one of these is refused with a word about the restart.
  if a.listen != b.listen:
    return "listen"
  if a.adminSocket != b.adminSocket:
    return "admin_socket"
  if a.auditFile != b.auditFile:
    return "audit.file"
  if a.auditStdout != b.auditStdout:
    return "audit.stdout"
  if a.auditMaxSizeMb != b.auditMaxSizeMb:
    return "audit.max_size_mb"
  if a.auditMaxFiles != b.auditMaxFiles:
    return "audit.max_files"
  if a.auditSync != b.auditSync:
    return "audit.sync"
  if a.auditWriteTimeoutSeconds != b.auditWriteTimeoutSeconds:
    return "audit.write_timeout_seconds"
  if a.limits != b.limits:
    return "limits"
  if a.transitMount != b.transitMount:
    return "transit.mount"
  if a.debugPprof != b.debugPprof:
    return "debug.pprof"
  if a.metricsEnabled != b.metricsEnabled:
    return "metrics.enabled"
  if a.metricsDetail != b.metricsDetail:
    return "metrics.detail"
  if a.kmsjsonEnabled != b.kmsjsonEnabled:
    return "kmsjson.enabled"
  if a.kmsgrpcEnabled != b.kmsgrpcEnabled:
    return "kmsgrpc.enabled"
  if a.kmsgrpcTokenPath != b.kmsgrpcTokenPath:
    return "kmsgrpc.token_path"
  if a.kmsrestEnabled != b.kmsrestEnabled:
    return "kmsrest.enabled"
  if a.kmsrestTenant != b.kmsrestTenant:
    return "kmsrest.tenant"
  if a.insecureLoopbackClient != b.insecureLoopbackClient:
    return "insecure_loopback_client"
  for t in b.tokens:
    for o in a.tokens:
      if o.name == t.name and o.typ == "pkcs11" and (
        o.module != t.module or o.tokenLabel != t.tokenLabel or
        o.tokenSerial != t.tokenSerial or o.pinFile != t.pinFile
      ):
        return "the module, slot or pin_file of token " & t.name
  ""

proc startApp*(cfg: Config): App =
  let audit = newAuditLog(
    cfg.auditFile,
    cfg.auditStdout,
    cfg.auditSync,
    int64(cfg.auditMaxSizeMb) shl 20,
    cfg.auditMaxFiles,
    cfg.auditWriteTimeoutSeconds,
  )
  let gen = newGeneration(cfg)
  let maxC = if cfg.limits.maxConcurrent == 0: 8 else: cfg.limits.maxConcurrent
  let q = if cfg.limits.queueSeconds == 0: 2 else: cfg.limits.queueSeconds
  let face = newFace(gen, audit, newGate(maxC, q * 1000), ProgramVersion)
  var reg: Registry = nil
  if cfg.metricsEnabled:
    reg = newRegistry(cfg.metricsDetail == "full")
    audit.observer = proc(e: Event, failed: bool) {.gcsafe.} =
      reg.observe(e, failed)
  App(
    cfg: cfg,
    gen: gen,
    audit: audit,
    face: face,
    server: newServer(cfg, face),
    metrics: reg,
  )

proc processGauges(): seq[Gauge] =
  try:
    let f = split(readFile("/proc/self/statm"))
    if f.len >= 2:
      result.add Gauge(
        name: "hsmgate_process_resident_bytes",
        help: "Resident memory of the process.",
        value: float64(parseInt(f[1]) * 4096),
      )
  except CatchableError as e:
    stderr.writeLine "nimhsm: metrics: the memory of the process is not read: " & e.msg
  try:
    var n = 0
    for _ in walkDir("/proc/self/fd"):
      inc n
    result.add Gauge(
      name: "hsmgate_process_open_fds",
      help: "Open file descriptors.",
      value: float64(n),
    )
  except CatchableError as e:
    stderr.writeLine "nimhsm: metrics: the open files are not counted: " & e.msg

proc metricsText*(a: App): string =
  var g: seq[Gauge]
  let toks = a.face.tokensNow
  var names: seq[string]
  for n in toks.keys:
    names.add n
  names.sort()
  for n in names:
    let state = toks[n].state
    for st in ["ready", "locked", "absent"]:
      g.add Gauge(
        name: "hsmgate_token_state",
        help: "1 for the state a token is in.",
        labels: "token=\"" & n & "\",state=\"" & st & "\"",
        value: (if st == state: 1.0 else: 0.0),
      )
  g.add Gauge(
    name: "hsmgate_gate_running",
    help: "Operations at the tokens now.",
    value: float64(a.face.gate.running),
  )
  g.add Gauge(
    name: "hsmgate_gate_waiting",
    help: "Operations waiting for their turn at the tokens.",
    value: float64(a.face.gate.inLine),
  )
  if a.cfg.kmsrestEnabled:
    let t = a.server.rest.tokens
    for (reason, v) in [
      ("client_limit", t.atClientLimit), ("table_full", t.atTableFull)
    ]:
      g.add Gauge(
        counter: true,
        name: "hsmgate_tokens_evicted_total",
        help:
          "Live access tokens given up for a new one, by face and by the limit that was met.",
        labels: "face=\"kmsrest\",reason=\"" & reason & "\"",
        value: float64(v),
      )
  g.add processGauges()
  a.metrics.render(g)

proc reload*(a: App, path: string): string =
  ## "" on success, else why nothing changed.
  a.audit.reopen()
  try:
    let next = loadConfig(path)
    let w = restartOnly(a.cfg, next)
    if w != "":
      return "a change of " & w & " needs a restart; the old configuration stays"
    let gen = newGeneration(next, a.gen.policy.c, a.gen.tokens)
    a.server.reloadTls(next)
    a.face.swap(gen)
    a.gen = gen
    a.cfg = next
    ""
  except CatchableError as e:
    e.msg
