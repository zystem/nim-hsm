## The admin socket: a unix socket of mode 0600 with GET /status, POST /unlock and GET /metrics
## (api/admin.yaml of hsmgate). The only door is the file mode of the socket.
import std/[net, nativesockets, posix, os, tables, algorithm, atomics, json]
import ./[http, http1, transit, backend, audit, util, pkcs11tok]

type Admin* = ref object
  face: Face
  path: string
  sock: Socket
  stopping*: Atomic[bool]
  metrics*: proc(): string {.gcsafe.} ## nil: metrics are off (404)

proc textReply(status: int, msg: string): HttpResponse =
  HttpResponse(
    status: status,
    headers: @[
      ("Content-Type", "text/plain; charset=utf-8"),
      ("X-Content-Type-Options", "nosniff"),
    ],
    body: msg & "\n",
  )

proc handle(a: Admin, r: HttpRequest): HttpResponse =
  case r.path
  of "/status":
    if r.meth != "GET":
      return textReply(405, "Method Not Allowed")
    let toks = a.face.tokensNow
    var names: seq[string]
    for n in toks.keys:
      names.add n
    names.sort()
    var body = "{"
    for i, n in names:
      if i > 0:
        body.add ","
      body.add goJsonString(n) & ":" & goJsonString(toks[n].state)
    return HttpResponse(
      status: 200,
      headers: @[("Content-Type", "text/plain; charset=utf-8")],
      body: body & "}\n",
    )
  of "/metrics":
    if r.meth != "GET" or a.metrics == nil:
      return textReply(404, "404 page not found")
    return HttpResponse(
      status: 200,
      headers: @[("Content-Type", "text/plain; version=0.0.4; charset=utf-8")],
      body: a.metrics(),
    )
  of "/unlock":
    if r.meth != "POST":
      return textReply(405, "Method Not Allowed")
    var tokenName = ""
    var pin = ""
    try:
      if r.body.len > 1024:
        return textReply(400, "bad request")
      let n = parseJson(r.body)
      if n.kind != JObject:
        return textReply(400, "bad request")
      if n.hasKey("token"):
        if n["token"].kind != JString:
          return textReply(400, "bad request")
        tokenName = n["token"].getStr
      if n.hasKey("pin"):
        if n["pin"].kind != JString:
          return textReply(400, "bad request")
        pin = n["pin"].getStr
    except CatchableError:
      return textReply(400, "bad request")
    defer:
      wipe(pin)
    let toks = a.face.tokensNow
    let lg = a.face.auditLog
    var ev = Event(client: "admin", face: "admin", key: tokenName, op: "unlock")
    # only a card has a PIN; soft tokens and unknown names take none
    if tokenName notin toks or not (toks[tokenName] of Pkcs11Token):
      ev.result = "not_lockable"
      discard lg.write(ev)
      return textReply(400, "this token takes no PIN")
    # the attempt is written down before the card is touched: with no log there is no unlock
    ev.result = "attempt"
    if not lg.write(ev):
      return textReply(503, "audit log unavailable")
    var bytes: seq[byte]
    for c in pin:
      bytes.add byte(c)
    defer:
      wipe(bytes)
    try:
      toks[tokenName].unlock(bytes)
    except CatchableError as e:
      ev.result = "refused"
      discard lg.write(ev)
      return textReply(403, e.msg)
    ev.result = "ok"
    if not lg.write(ev):
      return textReply(500, "unlocked, but the audit log could not record the result")
    return HttpResponse(
      status: 200,
      headers: @[("Content-Type", "text/plain; charset=utf-8")],
      body: "{\"state\":" & goJsonString(toks[tokenName].state) & "}\n",
    )
  else:
    return textReply(404, "404 page not found")

proc newAdmin*(face: Face, path: string): Admin =
  result = Admin(face: face, path: path)

proc listen*(a: Admin) =
  var st: Stat
  if lstat(a.path.cstring, st) == 0:
    if not S_ISSOCK(st.st_mode):
      raise
        newException(IOError, "admin_socket " & a.path & " exists and is not a socket")
    removeFile(a.path) # a stale socket of an earlier run is replaced
  let old = umask(0o177) # mode 0600 from the start, whatever the umask of the process
  a.sock = newSocket(
    nativesockets.Domain.AF_UNIX,
    nativesockets.SockType.SOCK_STREAM,
    nativesockets.Protocol.IPPROTO_IP,
    buffered = false,
  )
  try:
    a.sock.bindUnix(a.path)
  finally:
    discard umask(old)
  discard chmod(a.path.cstring, 0o600)
  a.sock.listen()

proc serveLoop*(a: Admin) =
  let fd = a.sock.getFd()
  while not a.stopping.load:
    var pfd = TPollfd(fd: cint(fd), events: POLLIN)
    if poll(addr pfd, 1, 300) <= 0:
      continue
    var client: Socket
    try:
      a.sock.accept(client)
    except OSError:
      continue
    try:
      var inbuf: seq[byte]
      var pr: ParsedRequest
      var buf = newSeq[byte](4096)
      var res = prNeedMore
      var t = 0
      while true:
        res = parseRequest(inbuf, pr, bodyLimit = 4096)
        if res != prNeedMore:
          break
        var cp = TPollfd(fd: cint(client.getFd()), events: POLLIN)
        if poll(addr cp, 1, 5000) <= 0:
          break
        let n = client.recv(addr buf[0], buf.len)
        if n <= 0:
          break
        inbuf.add buf.toOpenArray(0, n - 1)
        inc t
      let resp =
        if res == prOk:
          a.handle(pr.req)
        else:
          textReply(400, "bad request")
      let s = render(resp, false)
      if client.send(s.cstring, s.len) != s.len:
        stderr.writeLine "nimhsm: admin socket: the reply was not sent in full"
    except CatchableError as e:
      stderr.writeLine "nimhsm: admin socket: request failed: " & e.msg
    finally:
      try:
        client.close()
      except CatchableError as e:
        stderr.writeLine "nimhsm: admin socket: closing a connection failed: " & e.msg
  try:
    a.sock.close()
  except CatchableError as e:
    stderr.writeLine "nimhsm: admin socket: closing the socket failed: " & e.msg
  removeFile(a.path)
