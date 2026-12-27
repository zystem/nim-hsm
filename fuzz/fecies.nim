## Fuzz target for the sealed-value envelope (src/nimhsm/ecies.nim `parse`, and `fromHex`). The input is the text of a
## sealed value; the wanted fingerprint is taken from its second field half of the time so that the later checks are reached.
## Invariant: an accepted envelope has a 65-byte uncompressed point and a body that holds a nonce and a tag.
import ./harness
import std/strutils
import ../src/nimhsm/ecies

fuzzEntry(input):
  var eph, body: seq[byte]
  var suite: Suite
  let parts = input.split('.')
  let want =
    if parts.len == 4 and input.len mod 2 == 0:
      parts[1]
    else:
      ""
  if parse(input, want, eph, body, suite) == oeNone:
    doAssert eph.len == 65 and eph[0] == 4, "an accepted envelope has a bad point"
    doAssert body.len >= nonceLen(suite) + 16, "an accepted envelope has a short body"
    doAssert fromHex(toHex(body), eph) and eph == body, "hex does not round-trip"
