import ./testlib
import std/[unittest, strutils]
import ../src/nimhsm/[http, http1, b64]

proc parse(s: string, limit = MaxBodyBytes): (ParseResult, ParsedRequest) =
  var pr: ParsedRequest
  let r = parseRequest(s.toOpenArrayByte(0, s.high), pr, limit)
  (r, pr)

suite "http1 parser":
  test "a plain request":
    let (r, pr) = parse("GET /v1/sys/health HTTP/1.1\r\nHost: x\r\n\r\n")
    check r == prOk
    check pr.req.path == "/v1/sys/health"
    check pr.keepAlive
  test "needs more until the body is whole":
    check parse("PUT /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nabc")[0] == prNeedMore
    let (r, pr) = parse("PUT /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcdeEXTRA")
    check r == prOk
    check pr.req.body == "abcde"
    check pr.consumed == "PUT /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde".len
  test "a length and chunking together is refused (request smuggling)":
    check parse(
      "POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    )[0] == prBad
  test "two different lengths are refused":
    check parse("POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd")[
      0
    ] == prBad
  test "chunked":
    let (r, pr) = parse(
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    )
    check r == prOk
    check pr.req.body == "abcde"
  test "a bad chunk size":
    check parse(
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"
    )[0] == prBad
  test "a body over the limit":
    check parse("POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n", 10)[0] == prTooLarge
  test "malformed lines":
    check parse("GET / HTTP/2.0\r\n\r\n")[0] == prBad
    check parse("get / HTTP/1.1\r\n\r\n")[0] == prBad
    check parse("GET x HTTP/1.1\r\n\r\n")[0] == prBad
    check parse("GET / HTTP/1.1\r\nBad Header: x\r\n\r\n")[0] == prBad
    check parse("GET / HTTP/1.1\r\n folded: x\r\n\r\n")[0] == prBad
    check parse("GET /%zz HTTP/1.1\r\n\r\n")[0] == prBad
  test "a header block that never ends":
    check parse("GET / HTTP/1.1\r\n" & "X: " & "a".repeat(40000))[0] == prHeaderTooLarge
  test "percent-decoding and the raw path":
    let (r, pr) = parse("GET /a%2Fb?x=1 HTTP/1.1\r\n\r\n")
    check r == prOk
    check pr.req.path == "/a/b"
    check pr.req.rawPath == "/a%2Fb"
    check pr.req.query == "x=1"
  test "connection close and HTTP/1.0":
    check not parse("GET / HTTP/1.1\r\nConnection: close\r\n\r\n")[1].keepAlive
    check not parse("GET / HTTP/1.0\r\n\r\n")[1].keepAlive

suite "base64":
  test "round trip and Go's rules":
    for n in 0 .. 20:
      var b: seq[byte]
      for i in 0 ..< n:
        b.add byte(i * 7 + 3)
      var back: seq[byte]
      check b64decode(b64encode(b), back)
      check back == b
    var o: seq[byte]
    check not b64decode("AA", o) # padding is required
    check not b64decode("A", o)
    check not b64decode("AA=A", o)
    check not b64decode("!!!!", o)
    check b64decode("QQ==\r\n", o) # Go ignores \r and \n
    check o == @[byte('A')]
