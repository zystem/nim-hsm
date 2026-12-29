## A small HTTPS client for the commands: TLS 1.3 with a client certificate, ALPN http/1.1, one request on one connection.
import std/[net, nativesockets, posix, strutils, tables]
import bearssl_tls

## What the commands offer as ALPN. None for now: nim-hsm's own server takes part in no ALPN (its TLS library refuses a client without
## ALPN once a list is set), and a client that offers http/1.1 fails against it ("peer did not negotiate ALPN"). When hsmgate PR 167 is merged
## and the server sets the list [http/1.1], this becomes @["http/1.1"] (STATUS.md, "Waiting for a decision elsewhere").
const clientAlpn: seq[string] = @[]

type
  Response* = object
    status*: int
    headers*: Table[string, string]
    body*: string

  NetError* = object of CatchableError

proc waitReadable(fd: SocketHandle, ms: int): bool =
  var pfd = TPollfd(fd: cint(fd), events: POLLIN)
  poll(addr pfd, 1, cint(ms)) > 0

proc sendAll(s: Socket, data: openArray[byte]) =
  var off = 0
  while off < data.len:
    let n = s.send(unsafeAddr data[off], data.len - off)
    if n <= 0:
      raise newException(NetError, "send failed")
    off += n

proc request*(
    host: string,
    port: int,
    meth, path, body: string,
    caPem, certPem, keyPem: string,
    timeoutMs = 15000,
): Response =
  ## One request; raises NetError with a short reason (a certificate problem, a refused connection).
  let sock = newSocket(buffered = false)
  defer:
    sock.close()
  try:
    sock.connect(host, Port(port), timeoutMs)
  except CatchableError as e:
    raise newException(NetError, "cannot connect: " & e.msg)
  let cfg = tlsClientConfig(caPem, certPem, keyPem)
  cfg.setVersions(tls13, tls13)
  let t = newClientTls(cfg, host, clientAlpn)
  var inbuf: seq[byte]
  proc flush() =
    t.flush()
    let r = t.pullRecords()
    if r.len > 0:
      sendAll(sock, r)

  proc readSome(): bool =
    if not waitReadable(sock.getFd(), timeoutMs):
      return false
    var buf = newSeq[byte](16384)
    let n = sock.recv(addr buf[0], buf.len)
    if n <= 0:
      return false
    var off = 0
    var stalls = 0
    while off < n:
      let took = t.pushRecords(buf.toOpenArray(off, n - 1))
      off += took
      flush()
      t.checkPeer()
      t.pullApp(inbuf)
      if took == 0:
        inc stalls
        if stalls > 3:
          return false
    flush()
    t.checkPeer()
    t.pullApp(inbuf)
    true

  try:
    flush()
    while true:
      t.checkPeer()
      if t.handshakeDone:
        break
      if t.isClosed or not readSome():
        raise newException(NetError, "the TLS handshake did not complete")
    var req =
      meth & " " & path & " HTTP/1.1\r\nHost: " & host & ":" & $port &
      "\r\nContent-Type: application/json\r\nContent-Length: " & $body.len &
      "\r\nConnection: close\r\n\r\n" & body
    var off = 0
    while off < req.len:
      let n = t.pushApp(req.toOpenArrayByte(off, req.high))
      flush()
      if n <= 0 and t.isClosed:
        raise newException(NetError, "closed")
      off += n
    # read the answer: the head, then the body by Content-Length, or chunked, or until the end
    var headEnd = -1
    var chunked = false
    var need = -1
    var opened = true
    while true:
      if headEnd < 0:
        for i in 0 .. inbuf.len - 4:
          if inbuf[i] == 13 and inbuf[i + 1] == 10 and inbuf[i + 2] == 13 and
              inbuf[i + 3] == 10:
            (headEnd = i; break )
        if headEnd >= 0:
          var head = newString(headEnd)
          for i in 0 ..< headEnd:
            head[i] = char(inbuf[i])
          let lines = head.split("\r\n")
          let sl = lines[0].split(' ')
          if sl.len < 2:
            raise newException(NetError, "the answer is not HTTP")
          result.status = parseInt(sl[1])
          for l in lines[1 .. ^1]:
            let c = l.find(':')
            if c > 0:
              result.headers[l[0 ..< c].toLowerAscii] = l[c + 1 .. ^1].strip
          chunked =
            result.headers.getOrDefault("transfer-encoding").toLowerAscii == "chunked"
          if "content-length" in result.headers:
            need = parseInt(result.headers["content-length"])
      if headEnd >= 0 and not chunked and need >= 0 and inbuf.len >= headEnd + 4 + need:
        break
      if headEnd >= 0 and chunked:
        # decode what is there; the end is the zero chunk
        var pos = headEnd + 4
        var decoded = ""
        var done = false
        while true:
          var e = pos
          while e + 1 < inbuf.len and not (inbuf[e] == 13 and inbuf[e + 1] == 10):
            inc e
          if e + 1 >= inbuf.len:
            break
          var szs = newString(e - pos)
          for i in 0 ..< szs.len:
            szs[i] = char(inbuf[pos + i])
          let sz = parseHexInt(szs.strip)
          pos = e + 2
          if sz == 0:
            (done = true; break )
          if pos + sz + 2 > inbuf.len:
            break
          for i in 0 ..< sz:
            decoded.add char(inbuf[pos + i])
          pos += sz + 2
        if done:
          result.body = decoded
          return
      if not opened or t.isClosed or not readSome():
        break
    if headEnd < 0:
      raise newException(NetError, "the answer is cut short")
    let b = inbuf[headEnd + 4 .. ^1]
    result.body = newString(b.len)
    for i, x in b:
      result.body[i] = char(x)
    if need >= 0 and result.body.len > need:
      result.body.setLen need
    try:
      (t.close(); flush())
    except CatchableError as e:
      stderr.writeLine "nimhsm: https client: closing the connection failed: " & e.msg
  except TlsError as e:
    raise newException(NetError, e.msg)

proc tlsProbe*(
    host: string, port: int, caPem, certPem, keyPem: string, timeoutMs = 3000
) =
  ## The whole TLS 1.3 handshake, then nothing: in TLS 1.3 the client is done before the service has judged its certificate, so
  ## it waits a moment for an alert; silence means the service accepted it. Raises NetError otherwise.
  let sock = newSocket(buffered = false)
  defer:
    sock.close()
  try:
    sock.connect(host, Port(port), timeoutMs)
  except CatchableError as e:
    raise newException(NetError, "cannot connect: " & e.msg)
  let cfg = tlsClientConfig(caPem, certPem, keyPem)
  cfg.setVersions(tls13, tls13)
  let t = newClientTls(cfg, host, clientAlpn)
  var inbuf: seq[byte]
  proc flush() =
    t.flush()
    let r = t.pullRecords()
    if r.len > 0:
      sendAll(sock, r)

  proc readSome(ms: int): int = ## 1 read, 0 nothing in time, -1 closed
    if not waitReadable(sock.getFd(), ms):
      return 0
    var buf = newSeq[byte](16384)
    let n = sock.recv(addr buf[0], buf.len)
    if n <= 0:
      return -1
    # the engine may take less than it is given: the rest goes in after the engine has made room (as in `request`)
    var off = 0
    var stalls = 0
    while off < n:
      let took = t.pushRecords(buf.toOpenArray(off, n - 1))
      off += took
      flush()
      t.checkPeer()
      t.pullApp(inbuf)
      if took == 0:
        inc stalls
        if stalls > 3:
          return -1
      else:
        stalls = 0
    1

  try:
    flush()
    while true:
      t.checkPeer()
      if t.handshakeDone:
        break
      if t.isClosed or readSome(timeoutMs) <= 0:
        raise newException(NetError, "the TLS handshake did not complete")
    let r = readSome(300)
    if r < 0:
      raise newException(NetError, "the service closed the connection")
    # a fatal alert (the service refused our certificate) closes the engine at once, and the peer is already marked verified: ask the engine
    if t.isClosed:
      raise
        newException(NetError, "the service refused the connection: " & t.errorMessage)
    if inbuf.len > 0:
      raise newException(NetError, "the service sent data before any request")
  except TlsError as e:
    raise newException(NetError, e.msg)
