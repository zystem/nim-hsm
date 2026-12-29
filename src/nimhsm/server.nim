## The listener: TLS 1.3 with a required client certificate (or plain HTTP on a loopback address
## for one fixed client), one thread per connection, HTTP/1.1 keep-alive.
import std/[net, nativesockets, posix, os, strutils, atomics]
import bearssl_tls, bearssl_tls/peerid
import ./[config, http, http1, transit, kmsjson, kmsrest]

type
  Server* = ref object
    face*: Face
    rest*: RestFace
    cfg*: Config
    tls*: TlsConfig ## nil: plain HTTP (insecure_loopback_client)
    listener: Socket
    stopping*: Atomic[bool]
    active: Atomic[int]
    maxConns: int
    threads: seq[ptr ConnThread]

  ConnThread = object
    th: Thread[ptr ConnCtx]
    done: Atomic[bool]

  ConnCtx = object
    me: ptr ConnThread
    server: Server
    sock: Socket
    tls: TlsConfig
    remote: string

const
  idleMs = 120_000
  headMs = 30_000

proc identityOf*(cfg: Config): Identify =
  ## The client of the configuration whose identity matches the certificate; a header is never an identity.
  let clients = cfg.clients
  let fixed = cfg.insecureLoopbackClient
  result = proc(p: Peer): (string, bool) {.gcsafe.} =
    if fixed != "" and not p.verified:
      return (fixed, true)
    if not p.verified:
      for cl in clients:
        discard
      return ("", false)
    for cl in clients:
      let id = cl.identity
      var set = 0
      var ok = true
      if id.uri != "":
        inc set
        ok = ok and id.uri in p.uris
      if id.sha256 != "":
        inc set
        ok = ok and id.sha256.toLowerAscii == p.sha256
      if id.cn != "":
        inc set
        ok = ok and id.cn == p.cn
      if set > 0 and ok:
        return (cl.name, true)
    ("", false)

type Conn = object
  sock: Socket
  tls: TlsConn
  inbuf: seq[byte]

proc sendAll(c: Conn, data: openArray[byte]) =
  var off = 0
  while off < data.len:
    let n = c.sock.send(unsafeAddr data[off], data.len - off)
    if n <= 0:
      raise newException(IOError, "send failed")
    off += n

proc flushTls(c: Conn) =
  if c.tls == nil:
    return
  c.tls.flush()
  let recs = c.tls.pullRecords()
  if recs.len > 0:
    c.sendAll(recs)

proc readMore(c: var Conn, timeoutMs: int): bool =
  ## false: the peer closed or the time is up.
  var buf = newSeq[byte](16 * 1024)
  var n = 0
  var pfd = TPollfd(fd: cint(c.sock.getFd()), events: POLLIN)
  if poll(addr pfd, 1, cint(timeoutMs)) <= 0:
    return false
  try:
    n = c.sock.recv(addr buf[0], buf.len)
  except OSError:
    return false
  if n <= 0:
    return false
  if c.tls == nil:
    c.inbuf.add buf.toOpenArray(0, n - 1)
    return true
  # the engine's input buffer may take less than it is given: give the rest after the plaintext was pulled
  var off = 0
  var stalls = 0
  while off < n:
    let took = c.tls.pushRecords(buf.toOpenArray(off, n - 1))
    off += took
    c.flushTls()
    c.tls.checkPeer()
    c.tls.pullApp(c.inbuf)
    if took == 0:
      inc stalls
      if stalls > 3:
        return false
    else:
      stalls = 0
  c.flushTls()
  c.tls.checkPeer()
  c.tls.pullApp(c.inbuf)
  true

proc writeApp(c: Conn, s: string) =
  if c.tls == nil:
    c.sendAll(s.toOpenArrayByte(0, s.high))
    return
  var off = 0
  while off < s.len:
    let n = c.tls.pushApp(s.toOpenArrayByte(off, s.high))
    c.flushTls()
    if n <= 0:
      if c.tls.isClosed:
        raise newException(IOError, "closed")
    off += n

proc handshake(c: var Conn): bool =
  c.flushTls()
  while true:
    c.tls.checkPeer()
    if c.tls.handshakeDone:
      return true
    if c.tls.isClosed:
      return false
    if not c.readMore(headMs):
      return false

proc groupName(g: KeyExchangeGroup): string =
  ## the names hsmgate writes in the audit line (Go's)
  case g
  of kxX25519: "X25519"
  of kxSecp256r1: "CurveP256"
  of kxSecp384r1: "CurveP384"
  of kxSecp521r1: "CurveP521"
  of kxX25519Mlkem768: "X25519MLKEM768"
  else: ""

proc peerOf(c: Conn, remote: string): Peer =
  result.remoteAddr = remote
  if c.tls != nil:
    result.tlsGroup = groupName(c.tls.keyExchangeGroup)
    let der = c.tls.peerCert()
    if der.len > 0:
      let id = parsePeerCert(der)
      result.verified = true
      result.certDer = der
      result.cn = id.subject
      result.uris = id.uris
      result.sha256 = id.fingerprint

proc handleConn(ctx: ptr ConnCtx) {.thread, gcsafe.} =
  var cc = move ctx[]
  dealloc(ctx)
  var c = Conn(sock: cc.sock)
  let server = cc.server
  let me = cc.me
  defer:
    discard server.active.fetchSub(1)
    try:
      c.sock.close()
    except CatchableError as e:
      stderr.writeLine "nimhsm: closing a connection failed: " & e.msg
    me.done.store(true)
  try:
    if cc.tls != nil:
      c.tls = newServerTls(cc.tls, [])
        # a client that sends no ALPN (Go net/http with a custom TLS config) must get through
      if not c.handshake():
        return
    let peer = c.peerOf(cc.remote)
    while not server.stopping.load:
      var pr: ParsedRequest
      var res = prNeedMore
      var firstWait = true
      while true:
        res = parseRequest(c.inbuf, pr)
        if res != prNeedMore:
          break
        if pr.expectContinue:
          discard
        if not c.readMore(if c.inbuf.len == 0: idleMs else: headMs):
          return
      case res
      of prOk:
        c.inbuf = c.inbuf[pr.consumed .. ^1]
        var resp: HttpResponse
        {.cast(gcsafe).}:
          resp = (
            if isKmsJson(pr.req): serveKmsjson(server.face, pr.req, peer)
            elif server.rest.handles(pr.req): serveRest(server.rest, pr.req, peer)
            else: server.face.serve(pr.req, peer)
          )
        c.writeApp(render(resp, pr.keepAlive, pr.req.meth == "HEAD"))
        if not pr.keepAlive:
          break
      of prTooLarge:
        c.writeApp(
          render(
            HttpResponse(
              status: 413,
              headers: @[
                ("Content-Type", "application/json"), ("X-Hsmgate-Retryable", "false")
              ],
              body: "{\"errors\":[\"request body too large\"]}\n",
            ),
            false,
          )
        )
        break
      of prHeaderTooLarge:
        c.writeApp(
          render(
            HttpResponse(
              status: 431,
              headers: @[("Content-Type", "application/json")],
              body: "{\"errors\":[\"request header too large\"]}\n",
            ),
            false,
          )
        )
        break
      else:
        c.writeApp(
          render(
            HttpResponse(
              status: 400,
              headers: @[("Content-Type", "application/json")],
              body: "{\"errors\":[\"invalid request\"]}\n",
            ),
            false,
          )
        )
        break
    if c.tls != nil:
      c.tls.close()
      c.flushTls()
  except TlsError as e:
    stderr.writeLine "nimhsm: TLS: ", cc.remote, ": ", e.msg
  except CatchableError as e:
    stderr.writeLine "nimhsm: connection from ",
      cc.remote, " ended: ", e.name, ": ", e.msg
  except Defect as e:
    stderr.writeLine "nimhsm: internal error on a connection from ",
      cc.remote, ": ", e.name, ": ", e.msg

proc makeTlsConfig*(cfg: Config): TlsConfig =
  result = tlsServerConfig(
    readFile(cfg.tls.cert), readFile(cfg.tls.key), readFile(cfg.tls.clientCa)
  )
  result.setVersions(tls13, tls13)
  result.setSessionLifetime(0)
    # every connection is a full handshake: the chain is checked each time
  if cfg.certOptional:
    result.allowNoClientCert()
    # a client of `no_cert` may come without one: the faces judge it by its credential and its address
  result.enableMlkem768()
    # the hybrid exchange is taken when the client offers it, as hsmgate does
  if cfg.tls.requirePostQuantum:
    result.requireHybridGroup()
    # only X25519MLKEM768: the library has no other hybrid group

proc newServer*(cfg: Config, face: Face): Server =
  result = Server(cfg: cfg, face: face, rest: newRestFace(face))
  result.maxConns =
    if cfg.limits.maxConnections == 0: 128 else: cfg.limits.maxConnections
  if cfg.insecureLoopbackClient == "":
    result.tls = makeTlsConfig(cfg)

proc listen*(s: Server): string =
  ## Opens the listener; returns the address it listens on.
  let addrParts = s.cfg.listen.rsplit(':', 1)
  if addrParts.len != 2:
    raise newException(ValueError, "listen must be host:port")
  let host = addrParts[0].strip(chars = {'[', ']'})
  let port = parseInt(addrParts[1])
  s.listener = newSocket(buffered = false)
  s.listener.setSockOpt(OptReuseAddr, true)
  s.listener.bindAddr(Port(port), host)
  s.listener.listen()
  let (a, p) = s.listener.getLocalAddr()
  a & ":" & $int(p)

proc reap(s: Server) =
  var keep: seq[ptr ConnThread]
  for t in s.threads:
    if t.done.load:
      joinThread(t.th)
      dealloc(t)
    else:
      keep.add t
  s.threads = keep

proc serveLoop*(s: Server) =
  let fd = s.listener.getFd()
  while not s.stopping.load:
    s.reap()
    var pfd = TPollfd(fd: cint(fd), events: POLLIN)
    let r = poll(addr pfd, 1, 300)
    if r <= 0:
      continue
    if s.active.load >= s.maxConns:
      sleep(10)
      continue
    var client: Socket
    var remote = ""
    try:
      s.listener.acceptAddr(client, remote)
    except OSError:
      continue
    discard s.active.fetchAdd(1)
    var tls: TlsConfig = nil
    if s.tls != nil:
      tls = s.tls.share()
    let me = create(ConnThread)
    let ctx = create(ConnCtx)
    ctx[] = ConnCtx(me: me, server: s, sock: client, tls: tls, remote: remote)
    try:
      createThread(me.th, handleConn, ctx)
      s.threads.add me
    except CatchableError:
      discard s.active.fetchSub(1)
      client.close()
      dealloc(me)

proc stop*(s: Server) =
  s.stopping.store(true)

proc waitIdle*(s: Server, ms: int) =
  var waited = 0
  while s.active.load > 0 and waited < ms:
    sleep(20)
    waited += 20
  s.reap()

proc reloadTls*(s: Server, cfg: Config) =
  ## A new TLS configuration (certificates, CA) for the connections that come after; a
  ## connection that is open keeps the one it was made with (see SPEC.md, "What will differ").
  if cfg.insecureLoopbackClient != "":
    return
  s.tls = makeTlsConfig(cfg)
  s.cfg = cfg
