## SHA3-256 (FIPS 202): Keccak-f[1600] with the padding 0x06...0x80. BearSSL has SHAKE only, with another padding.
const rc = [
  0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808a'u64,
  0x8000000080008000'u64, 0x000000000000808b'u64, 0x0000000080000001'u64,
  0x8000000080008081'u64, 0x8000000000008009'u64, 0x000000000000008a'u64,
  0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000a'u64,
  0x000000008000808b'u64, 0x800000000000008b'u64, 0x8000000000008089'u64,
  0x8000000000008003'u64, 0x8000000000008002'u64, 0x8000000000000080'u64,
  0x000000000000800a'u64, 0x800000008000000a'u64, 0x8000000080008081'u64,
  0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64,
]
const rotc = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20,
  44,
]
const piln = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
]

proc rotl64(x: uint64, n: int): uint64 {.inline.} =
  (x shl n) or (x shr (64 - n))

proc keccakF(st: var array[25, uint64]) =
  var bc: array[5, uint64]
  for round in 0 ..< 24:
    for i in 0 ..< 5:
      bc[i] = st[i] xor st[i + 5] xor st[i + 10] xor st[i + 15] xor st[i + 20]
    for i in 0 ..< 5:
      let t = bc[(i + 4) mod 5] xor rotl64(bc[(i + 1) mod 5], 1)
      for j in countup(0, 20, 5):
        st[j + i] = st[j + i] xor t
    var t = st[1]
    for i in 0 ..< 24:
      let j = piln[i]
      let b = st[j]
      st[j] = rotl64(t, rotc[i])
      t = b
    for j in countup(0, 20, 5):
      for i in 0 ..< 5:
        bc[i] = st[j + i]
      for i in 0 ..< 5:
        st[j + i] = st[j + i] xor ((not bc[(i + 1) mod 5]) and bc[(i + 2) mod 5])
    st[0] = st[0] xor rc[round]

proc sha3_256*(data: openArray[byte]): array[32, byte] =
  const rate = 136
  var st: array[25, uint64]
  var buf: array[rate, byte]
  var n = 0
  template absorb() =
    for i in 0 ..< rate div 8:
      var w = 0'u64
      for k in 0 ..< 8:
        w = w or (uint64(buf[i * 8 + k]) shl (8 * k))
      st[i] = st[i] xor w
    keccakF(st)
    n = 0

  for b in data:
    buf[n] = b
    inc n
    if n == rate:
      absorb()
  for i in n ..< rate:
    buf[i] = 0
  buf[n] = buf[n] xor 0x06
  buf[rate - 1] = buf[rate - 1] xor 0x80
  absorb()
  for i in 0 ..< 32:
    result[i] = byte((st[i div 8] shr (8 * (i mod 8))) and 0xff)
