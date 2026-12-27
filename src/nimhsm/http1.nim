## HTTP/1.1 over a byte source: a strict, small parser (request line, headers, a body by
## Content-Length or chunked) and the response writer. Refuses what is ambiguous (a request
## smuggling needs two ways to say where the body ends).
import std/[strutils, tables, times]
import ./http

type
  ParseResult* = enum
    prNeedMore
    prOk
    prBad
    prTooLarge
    prHeaderTooLarge

  ParsedRequest* = object
    req*: HttpRequest
    consumed*: int
    keepAlive*: bool
    expectContinue*: bool

const
  MaxHeaderBytes* = 32 * 1024
  MaxHeaders = 100
  MaxBodyBytes* = 4 * (1 shl 20) + 4096 + 1024 ## the largest body any key can take

proc pctDecode(s: string, outp: var string): bool =
  outp = newStringOfCap(s.len)
  var i = 0
  while i < s.len:
    if s[i] == '%':
      if i + 2 >= s.len + 0 and i + 2 > s.high:
        return false
      let h = s.substr(i + 1, i + 2)
      if h[0] notin HexDigits or h[1] notin HexDigits:
        return false
      outp.add char(parseHexInt(h))
      i += 3
    else:
      outp.add s[i]
      inc i
  true

proc findHeaderEnd(b: openArray[byte]): int =
  var i = 0
  while i + 3 < b.len:
    if b[i] == 13 and b[i + 1] == 10 and b[i + 2] == 13 and b[i + 3] == 10:
      return i
    inc i
  -1

proc parseRequest*(
    b: openArray[byte], pr: var ParsedRequest, bodyLimit = MaxBodyBytes
): ParseResult =
  ## Looks at the buffered bytes: prNeedMore until a whole request is there.
  let he = findHeaderEnd(b)
  if he < 0:
    return if b.len > MaxHeaderBytes: prHeaderTooLarge else: prNeedMore
  if he > MaxHeaderBytes:
    return prHeaderTooLarge
  var head = newString(he)
  for i in 0 ..< he:
    head[i] = char(b[i])
  for ch in head:
    if ch == '\0' or (ch < ' ' and ch notin {'\r', '\n', '\t'}):
      return prBad
  let lines = head.split("\r\n")
  let rl = lines[0].split(' ')
  if rl.len != 3 or rl[0] == "" or rl[1] == "" or not rl[2].startsWith("HTTP/1."):
    return prBad
  for ch in rl[0]:
    if ch notin {'A' .. 'Z'}:
      return prBad
  if rl[2] notin ["HTTP/1.1", "HTTP/1.0"]:
    return prBad
  pr.req = HttpRequest(meth: rl[0])
  let target = rl[1]
  if not target.startsWith("/"):
    return prBad
  var rawPath = target
  let q = target.find('?')
  if q >= 0:
    rawPath = target[0 ..< q]
    pr.req.query = target[q + 1 .. ^1]
  pr.req.rawPath = rawPath
  if not pctDecode(rawPath, pr.req.path):
    return prBad
  if lines.len - 1 > MaxHeaders:
    return prHeaderTooLarge
  for i in 1 ..< lines.len:
    let l = lines[i]
    if l == "" or l[0] in {' ', '\t'}:
      return prBad
    let c = l.find(':')
    if c <= 0:
      return prBad
    let name = l[0 ..< c]
    for ch in name:
      if ch in {
        ' ', '\t', '"', '(', ')', ',', '/', ';', '<', '=', '>', '?', '@', '[', '\\',
        ']', '{', '}',
      }:
        return prBad
    let val = l[c + 1 .. ^1].strip(chars = {' ', '\t'})
    let key = name.toLowerAscii
    if key in pr.req.headers:
      if key == "content-length" and pr.req.headers[key] != val:
        return prBad
      if key == "transfer-encoding":
        return prBad
      pr.req.headers[key] =
        pr.req.headers[key] & (if key == "content-length": ""
        else: ", " & val)
    else:
      pr.req.headers[key] = val
  let conn = pr.req.header("connection").toLowerAscii
  pr.keepAlive =
    if rl[2] == "HTTP/1.0":
      "keep-alive" in conn
    else:
      "close" notin conn
  pr.expectContinue = pr.req.header("expect").toLowerAscii == "100-continue"
  let te = pr.req.header("transfer-encoding").toLowerAscii
  let cl = pr.req.header("content-length")
  let start = he + 4
  if te != "" and cl != "":
    return prBad
  if te != "":
    if te != "chunked":
      return prBad
    var pos = start
    var body = ""
    while true:
      var e = pos
      while e + 1 < b.len and not (b[e] == 13 and b[e + 1] == 10):
        inc e
      if e + 1 >= b.len:
        return prNeedMore
      var szs = newString(e - pos)
      for i in 0 ..< szs.len:
        szs[i] = char(b[pos + i])
      let semi = szs.find(';')
      if semi >= 0:
        szs = szs[0 ..< semi]
      szs = szs.strip
      if szs == "" or szs.len > 8:
        return prBad
      for ch in szs:
        if ch notin HexDigits:
          return prBad
      let sz = parseHexInt(szs)
      pos = e + 2
      if sz == 0:
        # trailers: none accepted beyond the final empty line
        if pos + 1 >= b.len:
          return prNeedMore
        if not (b[pos] == 13 and b[pos + 1] == 10):
          return prBad
        pos += 2
        break
      if body.len + sz > bodyLimit:
        return prTooLarge
      if pos + sz + 2 > b.len:
        return prNeedMore
      for i in 0 ..< sz:
        body.add char(b[pos + i])
      if not (b[pos + sz] == 13 and b[pos + sz + 1] == 10):
        return prBad
      pos += sz + 2
    pr.req.body = body
    pr.consumed = pos
    return prOk
  var n = 0
  if cl != "":
    if cl.len > 10:
      return prBad
    for ch in cl:
      if ch notin Digits:
        return prBad
    n = parseInt(cl)
  if n > bodyLimit:
    return prTooLarge
  if b.len < start + n:
    return prNeedMore
  pr.req.body = newString(n)
  for i in 0 ..< n:
    pr.req.body[i] = char(b[start + i])
  pr.consumed = start + n
  prOk

proc reason(status: int): string =
  case status
  of 100: "Continue"
  of 200: "OK"
  of 400: "Bad Request"
  of 403: "Forbidden"
  of 404: "Not Found"
  of 408: "Request Timeout"
  of 413: "Request Entity Too Large"
  of 429: "Too Many Requests"
  of 431: "Request Header Fields Too Large"
  of 500: "Internal Server Error"
  of 503: "Service Unavailable"
  else: "Status"

proc httpDate*(): string =
  getTime().utc.format("ddd, dd MMM yyyy HH:mm:ss") & " GMT"

proc render*(r: HttpResponse, keepAlive: bool, headOnly = false): string =
  result = "HTTP/1.1 " & $r.status & " " & reason(r.status) & "\r\n"
  for (k, v) in r.headers:
    result.add k & ": " & v & "\r\n"
  result.add "Date: " & httpDate() & "\r\n"
  result.add "Content-Length: " & $r.body.len & "\r\n"
  if not keepAlive:
    result.add "Connection: close\r\n"
  result.add "\r\n"
  if not headOnly:
    result.add r.body
