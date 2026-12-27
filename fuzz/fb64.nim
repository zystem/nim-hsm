## Fuzz target for the base64 reader (src/nimhsm/b64.nim). Invariant: what it accepts, written again and read again,
## gives the same bytes; what it writes is always read back.
import ./harness
import ../src/nimhsm/b64

fuzzEntry(input):
  var first: seq[byte]
  if b64decode(input, first):
    var second: seq[byte]
    doAssert b64decode(b64encode(first), second) and second == first,
      "base64 does not round-trip"
  var raw = newSeq[byte](input.len)
  for i, c in input:
    raw[i] = byte(c)
  var back: seq[byte]
  doAssert b64decode(b64encode(raw), back) and back == raw,
    "base64 of arbitrary bytes does not round-trip"
