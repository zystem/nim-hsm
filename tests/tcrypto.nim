import ./testlib
import std/[unittest]
import ../src/nimhsm/[crypto, ecies]

# Regression tests of the faults that the Wycheproof vectors found (tests/wycheproof, tools/wycheproof/run.py).
suite "crypto":
  test "HKDF refuses an output larger than 255 blocks of the hash":
    let ikm = @[1'u8, 2, 3]
    check hkdf(hkSha256, ikm, @[], @[], 255 * 32).len == 255 * 32
    expect ValueError: discard hkdf(hkSha256, ikm, @[], @[], 255 * 32 + 1)
    expect ValueError: discard hkdf(hkSha384, ikm, @[], @[], 255 * 48 + 1)
    expect ValueError: discard hkdf(hkSha512, ikm, @[], @[], 255 * 64 + 1)
    expect ValueError: discard hkdf(hkSha256, ikm, @[], @[], -1)

  test "ECDSA verification takes the one DER encoding of a signature":
    let priv = p256NewScalar()
    let pub = p256Public(priv)
    let digest = sha256(@[1'u8, 2, 3])
    let der = ecdsaSignDer(priv, digest)
    check ecdsaVerifyDer(pub, digest, der)
    # the length of the sequence in the long form (BER)
    check not ecdsaVerifyDer(pub, digest, @[0x30'u8, 0x81, der[1]] & der[2 .. ^1])
    # r with a useless leading zero
    var padded = der
    padded.insert(0'u8, 4)             # in front of the value of r
    padded.insert(0x00'u8, 4)
    padded[3] = padded[3] + 1
    padded[1] = padded[1] + 1
    check not ecdsaVerifyDer(pub, digest, padded)
    # a trailing byte, a truncated signature, an empty one
    check not ecdsaVerifyDer(pub, digest, der & @[0'u8])
    check not ecdsaVerifyDer(pub, digest, der[0 ..< der.len - 1])
    check not ecdsaVerifyDer(pub, digest, newSeq[byte](0))

  test "ML-KEM refuses inputs of a wrong length (an exception, not a crash)":
    expect ValueError: discard mlkemKeyFromSeed(newSeq[byte](63))
    expect ValueError: discard mlkemEncaps(newSeq[byte](10), newSeq[byte](32))
    expect ValueError: discard mlkemDecaps(newSeq[byte](10), newSeq[byte](10))

suite "p256Mul without a branch on the secret":
  test "a valid point gives the X coordinate, an invalid one gives false and zeros":
    let priv = p256NewScalar()
    let peer = p256Public(p256NewScalar())
    let ok = p256Mul(peer, priv)
    check ok[0]
    check ok[1] != default(array[32, byte])
    var bad = peer
    bad[40] = bad[40] xor 1               # off the curve
    let r = p256Mul(bad, priv)
    check not r[0]
    check r[1] == default(array[32, byte])
