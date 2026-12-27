## Fuzz target for the request signature check (src/nimhsm/sigv4.nim `verify`). The first line of the input is the
## Authorization header, the second the query, the rest the body. The secret is fixed, so nothing the fuzzer makes verifies.
## Invariant: nothing is accepted, and no exception leaves the check.
import ./harness
import std/[strutils, tables, options]
import ../src/nimhsm/[http, sigv4]

fuzzEntry(input):
  let lines = input.split('\n', 2)
  var r = HttpRequest(
    meth: "POST",
    path: "/",
    rawPath: "/",
    query: (if lines.len > 1: lines[1] else: ""),
    body: (if lines.len > 2: lines[2] else: ""),
  )
  r.headers = {
    "authorization": lines[0],
    "host": "localhost",
    "x-amz-date": "20261216T120000Z",
    "x-amz-target": "TrentService.Encrypt",
  }.toTable
  var akid = ""
  let err = verify(
    r,
    r.body,
    "local",
    "kms",
    proc(a: string): Option[string] {.gcsafe.} =
      some("0123456789abcdef0123456789abcdef01234567"),
    1_797_422_400'i64,
    akid,
  )
  doAssert err != seNone, "a request was accepted"
