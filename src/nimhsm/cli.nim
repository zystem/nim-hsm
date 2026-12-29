## The commands that are clients: encrypt, decrypt (the Transit API with a client certificate), ping, unlock.
## Port of cmd/hsmgate/client.go, ping.go and main.go of hsmgate.
import
  std/[
    os, strutils, tables, json, algorithm, times, terminal, posix, sets, net,
    nativesockets,
  ]
import ./[flags, httpsclient, b64, util]

const prog = "nimhsm"

proc goq(s: string): string =
  ## Go's %q for the strings we print
  result = "\""
  for c in s:
    case c
    of '"':
      result.add "\\\""
    of '\\':
      result.add "\\\\"
    of '\n':
      result.add "\\n"
    of '\t':
      result.add "\\t"
    of '\r':
      result.add "\\r"
    else:
      if c < ' ' or c == '\x7f':
        result.add "\\x" & toHex(ord(c), 2).toLowerAscii
      else:
        result.add c
  result.add "\""

proc env(name, def: string): string =
  let v = getEnv(name)
  if v != "": v else: def

type
  ApiError = object of CatchableError
    status: int
    messages: seq[string]
    retryable: bool
    retryAfter: int
    op: string

  Common = object
    address, mount, key, ca, cert, keyfile: string
    waitSec: float

proc commonDefs(): seq[FlagDef] =
  @[
    str(
      "addr",
      env("HSMGATE_ADDR", ""),
      "address of the service, https://host:8443 (env HSMGATE_ADDR)",
    ),
    str("mount", env("HSMGATE_MOUNT", "transit"), "Transit mount (env HSMGATE_MOUNT)"),
    str(
      "transit-key",
      env("HSMGATE_TRANSIT_KEY", ""),
      "name of the key in the service (env HSMGATE_TRANSIT_KEY)",
    ),
    str(
      "ca", env("HSMGATE_CA", ""), "CA certificate of the service, PEM (env HSMGATE_CA)"
    ),
    str("cert", env("HSMGATE_CERT", ""), "client certificate, PEM (env HSMGATE_CERT)"),
    str(
      "keyfile",
      env("HSMGATE_KEYFILE", ""),
      "private key of the client certificate, PEM (env HSMGATE_KEYFILE)",
    ),
    str(
      "wait", "1m",
      "how long to try again when the service says it may pass (locked token, busy, rate)",
    ),
  ]

proc ioDefs(sealing: bool): seq[FlagDef] =
  let (what, other) =
    if sealing:
      ("a value", "its ciphertext")
    else:
      ("a ciphertext", "the value")
  @[
    str("in", "-", "one file with " & what & ", or - for standard input"),
    str(
      "out", "-", "where " & other & " goes for -in: a file, or - for standard output"
    ),
    str(
      "in-dir",
      "",
      "a directory: every regular file in it (not those starting with a dot) is " & what,
    ),
    str(
      "out-dir",
      "",
      "a directory for " & other &
        " of -in-dir: a file of the same name each; also the default place for -in-files",
    ),
    list(
      "in-files",
      "files with " & what & ", a comma-separated list (the flag may be repeated)",
    ),
    list(
      "out-files",
      "where " & other &
        " of -in-files goes: a comma-separated list as long as -in-files, by position",
    ),
    str("context", "", "context of the single value (-in/-out)"),
    str(
      "context-prefix", "",
      "for -in-dir and -in-files: the context of a value is this prefix followed by the name of the ciphertext file",
    ),
    str(
      "mode",
      (if sealing: "0644" else: "0440"),
      "permission bits (octal) of the files that are written",
    ),
  ]

proc readCommon(f: Flags, c: var Common): string =
  c.address = f.get("addr")
  c.mount = f.get("mount")
  c.key = f.get("transit-key")
  c.ca = f.get("ca")
  c.cert = f.get("cert")
  c.keyfile = f.get("keyfile")
  if not parseDuration(f.get("wait"), c.waitSec):
    return "invalid value \"" & f.get("wait") & "\" for flag -wait"
  ""

# ---------------------------------------------------------------- the client of the Transit API

type Target = object
  host: string
  port: int
  base: string
  ca, cert, key: string

proc target(c: Common): Target =
  if c.address == "":
    raise newException(
      ValueError, "the address of the service is not set (-addr or HSMGATE_ADDR)"
    )
  if c.key == "":
    raise newException(
      ValueError, "the name of the key is not set (-transit-key or HSMGATE_TRANSIT_KEY)"
    )
  var a = c.address
  if not a.startsWith("https://"):
    if a.startsWith("http://"):
      raise newException(
        ValueError,
        "plain http is not supported by nimhsm; " & goq(c.address) &
          " needs https and a client certificate",
      )
    raise newException(
      ValueError, "the address " & goq(c.address) & " is not an http(s) URL"
    )
  a = a["https://".len .. ^1].strip(chars = {'/'}, leading = false)
  let colon = a.rfind(':')
  if colon < 0 or a.contains(']') and colon < a.rfind(']'):
    result.host = a.strip(chars = {'[', ']'})
    result.port = 443
  else:
    result.host = a[0 ..< colon].strip(chars = {'[', ']'})
    result.port = parseInt(a[colon + 1 .. ^1])
  result.base = "/v1/" & (if c.mount == "": "transit" else: c.mount) & "/"
  try:
    if c.ca != "":
      result.ca = readFile(c.ca)
    if c.cert != "":
      result.cert = readFile(c.cert)
    if c.keyfile != "":
      result.key = readFile(c.keyfile)
  except IOError as e:
    raise newException(ValueError, "the client certificate or CA: " & e.msg)
  if result.ca == "":
    raise newException(ValueError, "the CA file is not set (-ca or HSMGATE_CA)")

proc urlEscape(s: string): string =
  for c in s:
    if c in {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_', '.', '~'}:
      result.add c
    else:
      result.add '%' & toHex(ord(c), 2)

proc call(t: Target, c: Common, op: string, body: JsonNode): JsonNode =
  var resp: Response
  try:
    resp = request(
      t.host,
      t.port,
      "PUT",
      t.base & op & "/" & urlEscape(c.key),
      $body,
      t.ca,
      t.cert,
      t.key,
    )
  except NetError as e:
    var err =
      newException(ApiError, op & ": HTTP 0: cannot reach the service: " & e.msg)
    err.op = op
    err.messages = @["cannot reach the service: " & e.msg]
    err.retryable = true
    raise err
  if resp.status == 200:
    try:
      return parseJson(resp.body)
    except CatchableError:
      raise newException(ValueError, op & ": the answer is not JSON")
  var err = newException(ApiError, "")
  err.status = resp.status
  err.op = op
  err.retryable = resp.headers.getOrDefault("x-hsmgate-retryable") == "true"
  try:
    let j = parseJson(resp.body)
    if j.kind == JObject and j.hasKey("errors") and j["errors"].kind == JArray:
      for m in j["errors"]:
        err.messages.add m.getStr
  except CatchableError:
    err.messages.setLen 0
      # a body that is not what the server sends: no half-read messages
  try:
    let s = parseInt(resp.headers.getOrDefault("retry-after"))
    if s > 0:
      err.retryAfter = s
  except ValueError:
    err.retryAfter = 0 # not a number of seconds: no delay is offered
  err.msg =
    op & ": HTTP " & $err.status & ": " &
    (if err.messages.len > 0: err.messages.join("; ") else: "error")
  raise err

proc withRetry[T](c: Common, f: proc(): T {.closure.}): T =
  ## runs f again while it fails with a retryable error, until `wait` has passed (Retry-After, else 1 s doubling to 8 s)
  let deadline = epochTime() + c.waitSec
  var delay = 1.0
  while true:
    try:
      return f()
    except ApiError as e:
      if not e.retryable or epochTime() + delay > deadline:
        raise
      sleep(int((if e.retryAfter > 0: float(e.retryAfter) else: delay) * 1000))
      if delay < 8:
        delay *= 2

proc explain(e: ref ApiError, key, ctx: string): string =
  let msgs = e.messages.join(" ")
  if e.status == 0:
    return
      e.messages[0] &
      " (the service may be down, the address wrong, or the certificate not accepted)"
  if e.status == 403:
    return
      "permission denied: this client has no right to " & e.op & " with key " & goq(key) &
      " and context " & goq(ctx) &
      " (or the key does not exist, or the certificate is unknown to the service)"
  if e.status == 400 and "cannot be opened" in msgs:
    return
      "the ciphertext cannot be opened with key " & goq(key) & " and context " & goq(
        ctx
      ) & ": it was sealed with another key or another context, or it is damaged"
  if e.status == 400:
    return "the service refused the request: " & e.messages.join("; ")
  if e.status == 429:
    return "the rate limit of this client for this key is spent"
  if e.status == 503:
    return
      "the service cannot answer now (the token may be locked, or the line to it is full): " &
      e.messages.join("; ")
  e.msg

proc sealValue(t: Target, c: Common, plain: string, ctx: string): (string, int) =
  var body = %*{"plaintext": b64encode(cast[seq[byte]](plain))}
  if ctx != "":
    body["context"] = %b64encode(cast[seq[byte]](ctx))
  let j = withRetry(
    c,
    proc(): JsonNode =
      call(t, c, "encrypt", body),
  )
  let ct = j{"data", "ciphertext"}.getStr
  if ct == "":
    raise newException(ValueError, "encrypt: the answer has no ciphertext")
  (ct, j{"data", "key_version"}.getInt)

proc openValue(t: Target, c: Common, ct, ctx: string): string =
  var body = %*{"ciphertext": ct}
  if ctx != "":
    body["context"] = %b64encode(cast[seq[byte]](ctx))
  let j = withRetry(
    c,
    proc(): JsonNode =
      call(t, c, "decrypt", body),
  )
  var p: seq[byte]
  if not b64decode(j{"data", "plaintext"}.getStr, p):
    raise newException(ValueError, "decrypt: the answer is not base64")
  result = newString(p.len)
  for i, x in p:
    result[i] = char(x)
  wipe(p)

# ---------------------------------------------------------------- files

type Pair = object
  inp, outp, name: string

proc readValue(inp: string, maxBytes = 1 shl 20): string =
  if inp == "-":
    if isatty(stdin):
      stderr.write "value (not shown): "
      result = readPasswordFromStdin("")
      stderr.writeLine ""
      return
    result = stdin.readAll()
  else:
    result = readFile(inp)
  if result.len > maxBytes:
    raise newException(IOError, "the value is larger than 1 MiB")

proc trimOneNewline(s: string): string =
  result = s
  if result.endsWith("\n"):
    result.setLen result.len - 1
    if result.endsWith("\r"):
      result.setLen result.len - 1

proc writeAtomic(dst, data: string, mode: int) =
  ## next to the target, then renamed: a reader never sees half a value
  let dir = parentDir(dst)
  let tmp =
    (if dir == "": "." else: dir) /
    (".tmp-" & toHex(getCurrentProcessId(), 6) & "-" & $epochTime())
  writeFile(tmp, data)
  discard chmod(tmp.cstring, Mode(mode))
  moveFile(tmp, dst)

proc writeOut(path, text: string, mode: int) =
  if path == "-" or path == "":
    stdout.write text
  else:
    writeAtomic(path, text, mode)

proc expandPrefix(p: string): string =
  ## os.ExpandEnv of Go: $NAME and ${NAME}; an unset variable is empty
  var i = 0
  while i < p.len:
    if p[i] == '$' and i + 1 < p.len:
      if p[i + 1] == '{':
        let e = p.find('}', i + 2)
        if e > 0:
          result.add getEnv(p[i + 2 ..< e])
          i = e + 1
          continue
      elif p[i + 1] in IdentStartChars:
        var j = i + 1
        while j < p.len and p[j] in IdentChars:
          inc j
        result.add getEnv(p[i + 1 ..< j])
        i = j
        continue
    result.add p[i]
    inc i

proc validField(n: string): bool =
  if n == "" or n.len > 253 or n == "." or n == "..":
    return false
  for c in n:
    if not (c in {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-', '_', '.'}):
      return false
  true

proc contextOf(ns, name, field: string): string =
  if field == "":
    "k8s/" & ns & "/" & name & "/"
  else:
    "k8s/" & ns & "/" & name & "/" & field

proc die(cmd, msg: string, code = 1) {.noreturn.} =
  stderr.writeLine prog & " " & cmd & ": " & msg
  quit(code)

proc plan(f: Flags, sealing, manifest: bool, cmd: string): seq[Pair] =
  let inDir = f.get("in-dir")
  let inFiles = f.items("in-files")
  let outFiles = f.items("out-files")
  let outDir = f.get("out-dir")
  if outFiles.len > 0 and inFiles.len == 0:
    die(cmd, "-out-files needs -in-files", 2)
  if manifest and (outDir != "" or outFiles.len > 0):
    die(
      cmd,
      "-k8s prints a Secret manifest: it cannot be combined with -out-dir or -out-files",
      2,
    )
  if outFiles.len > 0 and outFiles.len != inFiles.len:
    die(
      cmd,
      "-in-files has " & $inFiles.len & " element(s) and -out-files has " & $outFiles.len &
        ": the lists must be of the same length",
      2,
    )
  let needOut = not manifest
  if inDir != "":
    if needOut and outDir == "":
      die(cmd, "-in-dir needs -out-dir", 2)
    var names: seq[string]
    try:
      for kind, p in walkDir(inDir):
        let n = extractFilename(p)
        if n.startsWith("."):
          continue
        var info: FileInfo
        try:
          info = getFileInfo(p, followSymlink = true)
        except OSError:
          continue
        if info.kind != pcFile:
          continue
        names.add n
    except OSError as e:
      die(cmd, e.msg)
    names.sort()
    for n in names:
      result.add Pair(inp: inDir / n, name: n, outp: (if needOut: outDir / n
        else: ""))
  for i, inp in inFiles:
    var p = Pair(inp: inp)
    if outFiles.len > 0:
      p.outp = outFiles[i]
    elif needOut and outDir != "":
      p.outp = outDir / extractFilename(inp)
    elif needOut:
      die(cmd, "-in-files needs -out-files or -out-dir", 2)
    result.add p
  var seenName = initTable[string, string]()
  var seenOut = initTable[string, string]()
  for p in result.mitems:
    if p.name == "":
      p.name = (
        if sealing and p.outp != "": extractFilename(p.outp)
        else: extractFilename(p.inp)
      )
    if p.name in seenName:
      die(
        cmd,
        seenName[p.name] & " and " & p.inp & " have the same name " & goq(p.name) &
          ", so the same context",
        2,
      )
    seenName[p.name] = p.inp
    if p.outp != "":
      if p.outp in seenOut:
        die(
          cmd,
          seenOut[p.outp] & " and " & p.inp & " would be written to the same place, " &
            p.outp,
          2,
        )
      seenOut[p.outp] = p.inp

proc fileMode(f: Flags, cmd: string): int =
  try:
    result = parseOctInt(f.get("mode"))
    if result > 0o777:
      raise newException(ValueError, "")
  except ValueError:
    die(cmd, "-mode is octal permission bits like 0440", 2)

proc checkSingle(f: Flags, cmd: string) =
  let multi = f.get("in-dir") != "" or f.items("in-files").len > 0
  if not multi:
    if f.get("context-prefix") != "" or f.get("out-dir") != "":
      die(
        cmd,
        "-context-prefix and -out-dir are for -in-dir and -in-files; for one value use -in, -out and -context",
        2,
      )
    return
  var bad: seq[string]
  for n in ["in", "out", "context"]:
    if f.isSet(n):
      bad.add "-" & n
  if bad.len > 0:
    die(
      cmd,
      bad.join(", ") &
        " is for one value and cannot be combined with -in-dir or -in-files",
      2,
    )

proc parseOrDie(cmd: string, defs: seq[FlagDef], args: seq[string]): Flags =
  try:
    result = parseFlags(defs, args)
  except HelpRequested:
    stderr.writeLine "usage: " & prog & " " & cmd & " [flags]\n" & usage(defs)
    quit(2)
  except FlagError as e:
    stderr.writeLine e.msg
    stderr.writeLine "usage: " & prog & " " & cmd & " [flags]\n" & usage(defs)
    quit(2)

# ---------------------------------------------------------------- encrypt, decrypt

proc runEncrypt*(args: seq[string]): int =
  const cmd = "encrypt"
  let defs =
    commonDefs() & ioDefs(true) &
    @[
      str(
        "k8s", "",
        "NAMESPACE/SECRET/FIELD for one value, NAMESPACE/SECRET for -in-dir and -in-files: sets the context (k8s/NAMESPACE/SECRET/FIELD) and prints a Kubernetes Secret manifest instead of ciphertext files",
      ),
      flag("raw", "keep a trailing newline of the input (by default one is removed)"),
    ]
  let f = parseOrDie(cmd, defs, args)
  checkSingle(f, cmd)
  let mode = fileMode(f, cmd)
  var c: Common
  let werr = readCommon(f, c)
  if werr != "":
    die(cmd, werr, 2)
  let multi = f.get("in-dir") != "" or f.items("in-files").len > 0
  var ctx = f.get("context")
  var prefix = f.get("context-prefix")
  var ns, name, field: string
  let manifest = f.get("k8s") != ""
  if manifest:
    let p = f.get("k8s").split('/')
    let want = if multi: 2 else: 3
    if p.len != want:
      die(
        cmd,
        "-k8s wants " & (
          if want == 2: "NAMESPACE/SECRET (with -in-dir or -in-files)"
          else: "NAMESPACE/SECRET/FIELD (for one value)"
        ) & " here",
        2,
      )
    for x in p:
      if x == "":
        die(cmd, "-k8s has an empty part", 2)
    if ctx != "" or prefix != "":
      die(
        cmd,
        "-k8s sets the context itself; do not give -context or -context-prefix as well",
        2,
      )
    ns = p[0]
    name = p[1]
    if want == 3:
      field = p[2]
      ctx = contextOf(ns, name, field)
    else:
      prefix = contextOf(ns, name, "")
  var t: Target
  try:
    t = target(c)
  except ValueError as e:
    die(cmd, e.msg, 2)
  let raw = f.on("raw")
  proc seal(plain, ctx: string): (string, int) =
    sealValue(t, c, plain, ctx)

  if not multi:
    var plain: string
    try:
      plain = readValue(f.get("in"))
    except CatchableError as e:
      die(cmd, e.msg)
    if not raw:
      plain = trimOneNewline(plain)
    if plain.len == 0:
      die(cmd, "the value is empty")
    var ct: string
    var ver: int
    try:
      (ct, ver) = seal(plain, ctx)
    except ApiError as e:
      die(cmd, explain(e, c.key, ctx))
    except CatchableError as e:
      die(cmd, e.msg)
    wipe(plain)
    var text = ct & "\n"
    if manifest:
      text =
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: " & name & "\n  namespace: " &
        ns & "\ntype: Opaque\nstringData:\n  " & field & ": " & goq(ct) & "\n"
    try:
      writeOut(f.get("out"), text, 0o644)
    except CatchableError as e:
      die(cmd, e.msg)
    stderr.writeLine "sealed under version " & $ver & " of key " & goq(c.key) &
      " with context " & goq(ctx)
    return 0
  if prefix == "":
    die(cmd, "-in-dir and -in-files need -context-prefix (or -k8s NAMESPACE/SECRET)", 2)
  prefix = expandPrefix(prefix)
  let pairs = plan(f, true, manifest, cmd)
  var done: seq[(Pair, string)]
  var failed = false
  for p in pairs:
    if manifest and not validField(p.name):
      stderr.writeLine prog & " encrypt: " & p.inp & ": " & goq(p.name) &
        " is not a valid key of a Secret (letters, digits, - _ .)"
      failed = true
      continue
    var plain: string
    try:
      plain = readValue(p.inp)
    except CatchableError as e:
      stderr.writeLine prog & " encrypt: " & p.name & ": " & e.msg
      failed = true
      continue
    if not raw:
      plain = trimOneNewline(plain)
    if plain.len == 0:
      stderr.writeLine prog & " encrypt: " & p.inp & ": the file is empty"
      failed = true
      continue
    let cx = prefix & p.name
    try:
      let (ct, _) = seal(plain, cx)
      done.add (p, ct)
    except ApiError as e:
      stderr.writeLine prog & " encrypt: " & p.name & ": " & explain(e, c.key, cx)
      failed = true
    except CatchableError as e:
      stderr.writeLine prog & " encrypt: " & p.name & ": " & e.msg
      failed = true
    wipe(plain)
  if failed:
    return 1
  if done.len == 0:
    stderr.writeLine prog & " encrypt: no files to seal"
    return 1
  if manifest:
    done.sort(
      proc(a, b: (Pair, string)): int =
        cmp(a[0].name, b[0].name)
    )
    var b =
      "apiVersion: v1\nkind: Secret\nmetadata:\n  name: " & name & "\n  namespace: " & ns &
      "\ntype: Opaque\nstringData:\n"
    for d in done:
      b.add "  " & d[0].name & ": " & goq(d[1]) & "\n"
    try:
      writeOut(f.get("out"), b, 0o644)
    except CatchableError as e:
      die(cmd, e.msg)
    stderr.writeLine "sealed " & $done.len & " file(s) under key " & goq(c.key) &
      ", contexts " & prefix & "<field>"
    return 0
  var written: seq[string]
  for d in done:
    try:
      createDir(parentDir(d[0].outp))
      writeAtomic(d[0].outp, d[1] & "\n", mode)
      written.add d[0].outp
    except CatchableError:
      for w in written:
        removeFile(w)
      stderr.writeLine prog & " encrypt: " & d[0].outp & ": cannot be written"
      return 1
  stderr.writeLine "sealed " & $done.len & " file(s) under key " & goq(c.key) &
    ", contexts " & prefix & "<name of the ciphertext file>"
  0

proc runDecrypt*(args: seq[string]): int =
  const cmd = "decrypt"
  let f = parseOrDie(cmd, commonDefs() & ioDefs(false), args)
  checkSingle(f, cmd)
  let mode = fileMode(f, cmd)
  var c: Common
  let werr = readCommon(f, c)
  if werr != "":
    die(cmd, werr, 2)
  var t: Target
  try:
    t = target(c)
  except ValueError as e:
    die(cmd, e.msg, 2)
  let multi = f.get("in-dir") != "" or f.items("in-files").len > 0
  if not multi:
    var rawIn: string
    try:
      rawIn = readValue(f.get("in"))
    except CatchableError as e:
      die(cmd, e.msg)
    let ctx = f.get("context")
    var p: string
    try:
      p = openValue(t, c, rawIn.strip, ctx)
    except ApiError as e:
      die(cmd, explain(e, c.key, ctx))
    except CatchableError as e:
      die(cmd, e.msg)
    defer:
      wipe(p)
    if f.get("out") == "-":
      stdout.write p
      return 0
    try:
      writeAtomic(f.get("out"), p, 0o600)
    except CatchableError as e:
      die(cmd, e.msg)
    return 0
  if f.get("context-prefix") == "":
    die(cmd, "-in-dir and -in-files need -context-prefix", 2)
  let prefix = expandPrefix(f.get("context-prefix"))
  let pairs = plan(f, false, false, cmd)
  var items: seq[(Pair, string)]
  var failed = false
  for p in pairs:
    var rawIn: string
    try:
      rawIn = readFile(p.inp)
    except CatchableError as e:
      stderr.writeLine prog & " decrypt: " & p.name & ": " & e.msg
      failed = true
      continue
    let ct = rawIn.strip
    if ct == "":
      stderr.writeLine prog & " decrypt: " & p.name & ": the file is empty"
      failed = true
      continue
    let cx = prefix & p.name
    try:
      items.add (p, openValue(t, c, ct, cx))
    except ApiError as e:
      stderr.writeLine prog & " decrypt: " & p.name & ": " & explain(e, c.key, cx)
      failed = true
    except CatchableError as e:
      stderr.writeLine prog & " decrypt: " & p.name & ": " & e.msg
      failed = true
  if failed:
    return 1
  if items.len == 0:
    stderr.writeLine prog & " decrypt: no ciphertext files"
    return 1
  var written: seq[string]
  for it in items:
    try:
      createDir(parentDir(it[0].outp))
      writeAtomic(it[0].outp, it[1], mode)
      written.add it[0].outp
    except CatchableError:
      for w in written:
        removeFile(w)
      stderr.writeLine prog & " decrypt: " & it[0].outp & ": cannot be written"
      return 1
  var names: seq[string]
  for it in items:
    names.add it[0].name
  names.sort()
  stderr.writeLine "decrypted " & $items.len & " value(s): " & names.join(", ")
  0

# ---------------------------------------------------------------- ping

proc runPing*(args: seq[string]): int =
  let defs = @[
    str("addr", "127.0.0.1:8443", "address to connect to"),
    str(
      "cert", "",
      "TLS mode: the certificate of the probe (a certificate of the CA that no client of the policy uses)",
    ),
    str("key", "", "TLS mode: the key of that certificate"),
    str("ca", "", "TLS mode: the CA that signed the certificate of the service"),
    str(
      "name", "",
      "TLS mode: the name the certificate of the service must carry (default: the host of -addr)",
    ),
    str("timeout", "3s", "give up after this long"),
  ]
  var f: Flags
  try:
    f = parseFlags(defs, args)
  except HelpRequested:
    stderr.writeLine "usage: " & prog &
      " ping [-addr host:port] [-cert file -key file -ca file [-name server-name]]\n" &
      usage(defs)
    return 0
  except FlagError as e:
    stderr.writeLine e.msg
    return 2
  var secs: float
  if not parseDuration(f.get("timeout"), secs):
    stderr.writeLine "invalid value \"" & f.get("timeout") & "\" for flag -timeout"
    return 2
  let a = f.get("addr")
  let colon = a.rfind(':')
  if colon < 0:
    stderr.writeLine prog & ": address " & a & ": missing port in address"
    return 1
  let host = a[0 ..< colon].strip(chars = {'[', ']'})
  var port = 0
  try:
    port = parseInt(a[colon + 1 .. ^1])
  except ValueError:
    stderr.writeLine prog & ": address " & a & ": invalid port"
    return 1
  let ms = int(secs * 1000)
  if f.get("cert") == "" and f.get("key") == "" and f.get("ca") == "":
    let s = newSocket(buffered = false)
    try:
      s.connect(host, Port(port), ms)
      return 0
    except CatchableError as e:
      stderr.writeLine prog & ": dial tcp " & a & ": " & e.msg
      return 1
    finally:
      s.close()
  if f.get("cert") == "" or f.get("key") == "" or f.get("ca") == "":
    stderr.writeLine prog & ": ping: -cert, -key and -ca go together"
    return 2
  try:
    tlsProbe(
      if f.get("name") != "":
        f.get("name")
      else:
        host,
      port,
      readFile(f.get("ca")),
      readFile(f.get("cert")),
      readFile(f.get("key")),
      ms,
    )
  except CatchableError as e:
    stderr.writeLine prog & ": " & e.msg
    return 1
  0

# ---------------------------------------------------------------- unlock

proc runUnlock*(adminSocket, tokenName: string, pinStdin: bool): int =
  ## Hands the PIN to the running service over its admin socket; the PIN is never an argument.
  if adminSocket == "" or tokenName == "":
    stderr.writeLine prog &
      ": unlock needs admin_socket in the configuration and -token NAME"
    return 1
  var pin: string
  if pinStdin:
    pin = stdin.readLine().strip(chars = {'\r', '\n'}, leading = false)
  else:
    stderr.write "PIN for " & tokenName & ": "
    pin = readPasswordFromStdin("")
    stderr.writeLine ""
  let body = $(%*{"token": tokenName, "pin": pin})
  wipe(pin)
  var s: Socket
  try:
    s = newSocket(
      nativesockets.Domain.AF_UNIX,
      nativesockets.SockType.SOCK_STREAM,
      nativesockets.Protocol.IPPROTO_IP,
      buffered = false,
    )
    s.connectUnix(adminSocket)
    s.send(
      "POST /unlock HTTP/1.1\r\nHost: admin\r\nContent-Type: application/json\r\nContent-Length: " &
        $body.len & "\r\nConnection: close\r\n\r\n" & body
    )
    var data = ""
    while true:
      var buf = newString(4096)
      let n = s.recv(addr buf[0], buf.len)
      if n <= 0:
        break
      data.add buf[0 ..< n]
    let parts = data.split("\r\n\r\n", 1)
    let status = parseInt(parts[0].splitWhitespace()[1])
    let text =
      if parts.len > 1:
        parts[1]
      else:
        ""
    if status != 200:
      stderr.writeLine prog & ": " & text.strip
      return 1
    stdout.write text
    return 0
  except CatchableError as e:
    stderr.writeLine prog & ": " & e.msg
    return 1
  finally:
    if s != nil:
      s.close()
