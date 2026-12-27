## Fuzz target for the HTTP/1.1 request parser (src/nimhsm/http1.nim): the same entry point as the server,
## with the same limits. Invariants: what the parser says it consumed lies inside the input; parsing the
## consumed prefix again gives the same answer, method, path and body (it must not depend on what follows).
import ./harness
import ../src/nimhsm/[http, http1]

proc parse(s: string, pr: var ParsedRequest): ParseResult =
  if s.len == 0:
    parseRequest(newSeq[byte](0), pr)
  else:
    parseRequest(s.toOpenArrayByte(0, s.high), pr)

fuzzEntry(input):
  var pr: ParsedRequest
  if parse(input, pr) == prOk:
    doAssert pr.consumed >= 0 and pr.consumed <= input.len, "consumed outside the input"
    var again: ParsedRequest
    doAssert parse(input[0 ..< pr.consumed], again) == prOk,
      "the consumed prefix is not parsed again"
    doAssert again.consumed == pr.consumed and again.req.path == pr.req.path and
      again.req.body == pr.req.body and again.req.meth == pr.req.meth,
      "a second parse differs"
