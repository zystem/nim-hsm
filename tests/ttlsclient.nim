## The TLS client of the commands (src/nimhsm/httpsclient.nim) refuses a certificate it must not trust.
##
## A server runs in a thread of this program on a port the kernel chose (port 0). Certificates are made with `openssl` (started with
## an argument list, never through a shell) in a temporary folder: a CA, a server certificate and a client certificate signed by it,
## the same for a second CA that the client does not trust, and a server certificate that expired in 2020. Every refusal is
## checked against a control that succeeds with the same server, so that a refusal cannot come from a broken setup.
import ./testlib
import
  std/[posix, unittest, os, osproc, net, nativesockets, strutils, streams, tempfiles]
import bearssl_tls
import ../src/nimhsm/httpsclient

type ServeArg = object
  sock: Socket
  cert, key, clientCa: string

proc serveOne(a: ServeArg) {.thread.} =
  ## Accepts one connection and runs the TLS handshake; the client decides what happens next.
  try:
    var c = newSocket(buffered = false)
    a.sock.accept(c)
    defer:
      c.close()
    let t = newServerTls(tlsServerConfig(a.cert, a.key, a.clientCa), [])
    proc pump() =
      t.flush()
      let r = t.pullRecords()
      if r.len > 0:
        discard c.send(unsafeAddr r[0], r.len)

    pump()
    var buf = newSeq[byte](16384)
    while not t.isClosed:
      var pfd = TPollfd(fd: cint(c.getFd()), events: POLLIN)
      if poll(addr pfd, 1, 3000) <= 0:
        break
      let n = c.recv(addr buf[0], buf.len)
      if n <= 0:
        break
      var off = 0
      var stalls = 0
      while off < n:
        let took = t.pushRecords(buf.toOpenArray(off, n - 1))
        off += took
        pump()
        if took == 0:
          inc stalls
          if stalls > 3:
            break
      try:
        t.checkPeer()
      except TlsError:
        pump()
        break
  except CatchableError:
    discard
    # the client decides the verdict; a server that failed makes the client's check fail

proc openssl(dir: string, args: varargs[string]) =
  let p = startProcess(
    "openssl", workingDir = dir, args = @args, options = {poUsePath, poStdErrToStdOut}
  )
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  if code != 0:
    raise newException(IOError, "openssl " & args.join(" ") & " failed:\n" & output)

type Ca = object
  dir, pem: string

proc newCa(root, name: string): Ca =
  let d = root / name
  createDir d
  writeFile(d / "idx", "")
  writeFile(d / "ser", "01\n")
  writeFile(
    d / "ca.cnf",
    "[ca]\ndefault_ca=c\n[c]\ndatabase=idx\nnew_certs_dir=.\nserial=ser\ndefault_md=sha256\npolicy=p\n" &
      "copy_extensions=copy\n[p]\ncommonName=supplied\n",
  )
  openssl(
    d,
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    "ca.key",
    "-out",
    "ca.pem",
    "-subj",
    "/CN=" & name,
    "-days",
    "2",
  )
  Ca(dir: d, pem: readFile(d / "ca.pem"))

proc issue(ca: Ca, name, san: string, expired = false): (string, string) =
  ## A certificate and its key (PEM) signed by `ca`; `san` is `DNS:...` or `DNS:...,IP:...`.
  openssl(
    ca.dir,
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    name & ".key",
    "-out",
    name & ".csr",
    "-subj",
    "/CN=" & name,
    "-addext",
    "subjectAltName=" & san,
  )
  let dates =
    if expired:
      @["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"]
    else:
      @["-days", "2"]
  openssl(
    ca.dir,
    @[
      "ca",
      "-batch",
      "-config",
      "ca.cnf",
      "-cert",
      "ca.pem",
      "-keyfile",
      "ca.key",
      "-in",
      name & ".csr",
      "-out",
      name & ".pem",
      "-notext",
    ] & dates,
  )
  (readFile(ca.dir / (name & ".pem")), readFile(ca.dir / (name & ".key")))

proc withServer(cert, key, clientCa: string, client: proc(port: int) {.closure.}) =
  ## One server on a port of the kernel's choosing, for one connection; `client` runs against it.
  let s = newSocket(buffered = false)
  s.setSockOpt(OptReuseAddr, true)
  s.bindAddr(Port(0), "127.0.0.1")
  s.listen()
  let port = int(s.getLocalAddr()[1])
  var th: Thread[ServeArg]
  createThread(
    th, serveOne, ServeArg(sock: s, cert: cert, key: key, clientCa: clientCa)
  )
  try:
    client(port)
  finally:
    joinThread(th)
    s.close()

proc probeError(port: int, name: string, ca, cert, key: string): string =
  ## "" when the probe succeeds, else the reason the client gave.
  try:
    tlsProbe(name, port, ca, cert, key)
    ""
  except NetError as e:
    e.msg

let root = createTempDir("nimhsm-tlsclient-", "")
addQuitProc(
  proc() {.noconv.} =
    removeDir(root)
)

let good = newCa(root, "goodca")
let other = newCa(root, "otherca")
let (srvCert, srvKey) = good.issue("server", "DNS:localhost")
let (cliCert, cliKey) = good.issue("client", "DNS:client")
let (otherSrvCert, otherSrvKey) = other.issue("server", "DNS:localhost")
let (otherCliCert, otherCliKey) = other.issue("client", "DNS:client")
let (oldCert, oldKey) = good.issue("old", "DNS:localhost", expired = true)

suite "the TLS client refuses a certificate it must not trust":
  test "control: a server of the trusted CA is accepted":
    var err = "not run"
    withServer(
      srvCert,
      srvKey,
      good.pem,
      proc(port: int) =
        err = probeError(port, "localhost", good.pem, cliCert, cliKey),
    )
    check err == ""

  test "a server certificate of a CA that is not trusted is refused":
    var err = ""
    withServer(
      otherSrvCert,
      otherSrvKey,
      good.pem,
      proc(port: int) =
        err = probeError(port, "localhost", good.pem, cliCert, cliKey),
    )
    check "not signed by a trusted CA" in err

  test "a server certificate that has expired is refused":
    var err = ""
    withServer(
      oldCert,
      oldKey,
      good.pem,
      proc(port: int) =
        err = probeError(port, "localhost", good.pem, cliCert, cliKey),
    )
    check "expired" in err

  test "a server name that is not in the certificate is refused":
    var err = ""
    withServer(
      srvCert,
      srvKey,
      good.pem,
      proc(port: int) =
        err = probeError(port, "127.0.0.1", good.pem, cliCert, cliKey),
    )
    check "server name does not match" in err

  test "a self-signed server certificate is refused":
    # the CA certificate itself, offered as the server's (it is not for a server, and nothing trusted signed it)
    var err = ""
    withServer(
      other.pem,
      readFile(other.dir / "ca.key"),
      good.pem,
      proc(port: int) =
        err = probeError(port, "localhost", good.pem, cliCert, cliKey),
    )
    check err.len > 0
    check "not signed by a trusted CA" in err or "server name does not match" in err

  test "request refuses the same certificates, before it sends anything":
    var err = ""
    withServer(
      otherSrvCert,
      otherSrvKey,
      good.pem,
      proc(port: int) =
        try:
          discard request(
            "localhost", port, "GET", "/v1/sys/health", "", good.pem, cliCert, cliKey,
            3000,
          )
        except NetError as e:
          err = e.msg,
    )
    check "not signed by a trusted CA" in err

  test "control: the service refuses a client certificate of a CA it does not trust, and takes its own":
    var okErr = "not run"
    withServer(
      srvCert,
      srvKey,
      good.pem,
      proc(port: int) =
        okErr = probeError(port, "localhost", good.pem, cliCert, cliKey),
    )
    check okErr == ""
    var err = ""
    withServer(
      srvCert,
      srvKey,
      good.pem,
      proc(port: int) =
        err = probeError(port, "localhost", good.pem, otherCliCert, otherCliKey),
    )
    check "fatal alert" in err
