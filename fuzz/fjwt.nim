## Fuzz target for the bearer token readers (src/nimhsm/jwt.nim `peekIssuer` and `verifyJwt`). The key is a fixed one, so a
## token is refused at the signature at the latest; what is fuzzed is everything read before it (header, claims, times).
## Invariant: nothing is accepted (the key signs nothing the fuzzer can make), and no exception leaves the reader.
import ./harness
import ../src/nimhsm/jwt

let pub = RsaPub(n: (block:
                      var n = newSeq[byte](256)
                      for i in 0 ..< n.len: n[i] = 0xC3
                      n),
                 e: @[1'u8, 0, 1])

fuzzEntry(input):
  discard peekIssuer(input)
  for sub in [subAny, subOptional, subIssuer]:
    for ps in [false, true]:
      var claims: Claims
      doAssert verifyJwt(input, pub, 1_800_000_000'i64, @["aud"], sub, ps, claims) != jeNone, "a token was accepted"
