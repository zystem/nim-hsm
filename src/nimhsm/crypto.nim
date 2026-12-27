## Thin wrappers over BearSSL: the only place of this project's crypto that calls C.
import std/sysrand
import ./util
import
  bearssl/abi/
    [bearssl_ec, bearssl_hash, bearssl_kdf, bearssl_aead, bearssl_block, bearssl_hmac]

type HashKind* = enum
  hkSha256
  hkSha384
  hkSha512

proc randomBytes*(n: int): seq[byte] =
  result = newSeq[byte](n)
  if n > 0 and not urandom(result):
    raise newException(OSError, "no system randomness")

proc sha256*(data: openArray[byte]): array[32, byte] =
  var c: Sha256Context
  sha256Init(c)
  if data.len > 0:
    sha256Update(c, unsafeAddr data[0], csize_t(data.len))
  sha256Out(c, addr result[0])

proc hkdf*(kind: HashKind, ikm, salt, info: openArray[byte], outLen: int): seq[byte] =
  ## RFC 5869: at most 255 blocks of the hash; a larger (or a negative) size is refused, not cut or filled with zeros.
  let hashLen = (
    case kind
    of hkSha256: 32
    of hkSha384: 48
    of hkSha512: 64
  )
  if outLen < 0 or outLen > 255 * hashLen:
    raise newException(ValueError, "HKDF output is at most 255 blocks of the hash")
  var hc: HkdfContext
  let vt = (
    case kind
    of hkSha256: addr sha256Vtable
    of hkSha384: addr sha384Vtable
    of hkSha512: addr sha512Vtable
  )
  hkdfInit(hc, vt, (if salt.len > 0: unsafeAddr salt[0] else: nil), csize_t(salt.len))
  hkdfInject(hc, (if ikm.len > 0: unsafeAddr ikm[0] else: nil), csize_t(ikm.len))
  hkdfFlip(hc)
  result = newSeq[byte](outLen)
  discard hkdfProduce(
    hc,
    (if info.len > 0: unsafeAddr info[0] else: nil),
    csize_t(info.len),
    addr result[0],
    csize_t(outLen),
  )

proc gcmRunAll(
    key, nonce, aad: openArray[byte], data: var seq[byte], enc: bool
): array[16, byte] =
  var keys: AesCtCtrKeys
  aesCtCtrInit(keys, unsafeAddr key[0], csize_t(key.len))
  var gc: GcmContext
  gcmInit(gc, addr keys.vtable, ghashCtmul)
  gcmReset(gc, unsafeAddr nonce[0], csize_t(nonce.len))
  if aad.len > 0:
    gcmAadInject(gc, unsafeAddr aad[0], csize_t(aad.len))
  gcmFlip(gc)
  if data.len > 0:
    gcmRun(gc, cint(enc), addr data[0], csize_t(data.len))
  gcmGetTag(gc, addr result[0])

proc aesGcmSeal*(key, nonce, aad, plain: openArray[byte]): seq[byte] =
  ## ciphertext || 16-byte tag
  result = @plain
  let tag = gcmRunAll(key, nonce, aad, result, true)
  result.add tag

proc aesGcmOpen*(key, nonce, aad, sealed: openArray[byte], plain: var seq[byte]): bool =
  if sealed.len < 16:
    return false
  let n = sealed.len - 16
  plain = @(sealed.toOpenArray(0, n - 1))
  let tag = gcmRunAll(key, nonce, aad, plain, false)
  var diff = 0'u8
  for i in 0 ..< 16:
    diff = diff or (tag[i] xor sealed[n + i])
  if diff != 0:
    (plain = @[]; return false)
  true

proc p256Mul*(
    point65: openArray[byte], scalar32: openArray[byte]
): (bool, array[32, byte]) =
  ## ECDH: X coordinate of scalar * point. false when the point is not valid.
  ## The result is built in `result` itself (a local copy of the shared secret would stay in the dead stack), and the working point is zeroed.
  if point65.len != 65 or point65[0] != 4 or scalar32.len != 32:
    return
  let impl = ecGetDefault()
  var p: array[65, byte]
  for i in 0 ..< 65:
    p[i] = point65[i]
  # no branch on the result of the multiplication: it is computed with the secret scalar, and a branch on anything
  # derived from it is what the constant-time test (tests/ctgrind) looks for. The X coordinate is masked to zero
  # when the point was not valid, so that false still comes with zeros.
  let r = impl.mul(addr p[0], 65, unsafeAddr scalar32[0], 32, EC_secp256r1)
  var xl: csize_t
  let off = impl.xoff(EC_secp256r1, xl)
  let mask = byte(0'u32 - (r and 1'u32))
  for i in 0 ..< 32:
    result[1][i] = p[int(off) + i] and mask
  result[0] = (r == 1'u32)
  burn(addr p[0], 65)
    # the whole point is a secret: the X coordinate is the shared secret, and Y gives X

proc p256Public*(scalar32: openArray[byte]): seq[byte] =
  let impl = ecGetDefault()
  result = newSeq[byte](65)
  discard impl.mulgen(addr result[0], unsafeAddr scalar32[0], 32, EC_secp256r1)

proc p256NewScalar*(): seq[byte] =
  ## random scalar in [1, n-1] by rejection
  let impl = ecGetDefault()
  var ol: csize_t
  let ord = impl.order(EC_secp256r1, ol)
  let o = cast[ptr UncheckedArray[byte]](ord)
  while true:
    let s = randomBytes(32)
    var lt = false
    var zero = true
    for i in 0 ..< 32:
      if s[i] != 0:
        zero = false
    for i in 0 ..< 32:
      if s[i] < o[i]:
        (lt = true; break )
      elif s[i] > o[i]:
        break
    if lt and not zero:
      return s

proc rotl(x: uint32, n: int): uint32 {.inline.} =
  (x shl n) or (x shr (32 - n))

proc hchacha20(key, nonce16: openArray[byte]): array[32, byte] =
  var st: array[16, uint32]
  st[0] = 0x61707865'u32
  st[1] = 0x3320646e'u32
  st[2] = 0x79622d32'u32
  st[3] = 0x6b206574'u32
  proc le(b: openArray[byte], o: int): uint32 =
    uint32(b[o]) or (uint32(b[o + 1]) shl 8) or (uint32(b[o + 2]) shl 16) or
      (uint32(b[o + 3]) shl 24)

  for i in 0 ..< 8:
    st[4 + i] = le(key, 4 * i)
  for i in 0 ..< 4:
    st[12 + i] = le(nonce16, 4 * i)
  template qr(a, b, c, d: int) =
    st[a] += st[b]
    st[d] = rotl(st[d] xor st[a], 16)
    st[c] += st[d]
    st[b] = rotl(st[b] xor st[c], 12)
    st[a] += st[b]
    st[d] = rotl(st[d] xor st[a], 8)
    st[c] += st[d]
    st[b] = rotl(st[b] xor st[c], 7)

  for _ in 0 ..< 10:
    qr(0, 4, 8, 12)
    qr(1, 5, 9, 13)
    qr(2, 6, 10, 14)
    qr(3, 7, 11, 15)
    qr(0, 5, 10, 15)
    qr(1, 6, 11, 12)
    qr(2, 7, 8, 13)
    qr(3, 4, 9, 14)
  let idx = [0, 1, 2, 3, 12, 13, 14, 15]
  for j in 0 ..< 8:
    let w = st[idx[j]]
    for k in 0 ..< 4:
      result[4 * j + k] = byte((w shr (8 * k)) and 0xff)

proc xchachaRun(
    key, nonce24, aad: openArray[byte], data: var seq[byte], enc: bool
): array[16, byte] =
  let sub = hchacha20(key, nonce24.toOpenArray(0, 15))
  var iv: array[12, byte]
  for i in 0 ..< 8:
    iv[4 + i] = nonce24[16 + i]
  poly1305CtmulRun(
    unsafeAddr sub[0],
    addr iv[0],
    (if data.len > 0: addr data[0] else: nil),
    csize_t(data.len),
    (if aad.len > 0: unsafeAddr aad[0] else: nil),
    csize_t(aad.len),
    addr result[0],
    chacha20CtRun,
    cint(enc),
  )

proc xchachaSeal*(key, nonce, aad, plain: openArray[byte]): seq[byte] =
  result = @plain
  let tag = xchachaRun(key, nonce, aad, result, true)
  result.add tag

proc xchachaOpen*(
    key, nonce, aad, sealed: openArray[byte], plain: var seq[byte]
): bool =
  if sealed.len < 16:
    return false
  let n = sealed.len - 16
  plain = @(sealed.toOpenArray(0, n - 1))
  let tag = xchachaRun(key, nonce, aad, plain, false)
  var diff = 0'u8
  for i in 0 ..< 16:
    diff = diff or (tag[i] xor sealed[n + i])
  if diff != 0:
    (plain = @[]; return false)
  true

proc p256ValidScalar*(s: openArray[byte]): bool =
  if s.len != 32:
    return false
  let impl = ecGetDefault()
  var ol: csize_t
  let o = cast[ptr UncheckedArray[byte]](impl.order(EC_secp256r1, ol))
  var zero = true
  for i in 0 ..< 32:
    if s[i] != 0:
      zero = false
  if zero:
    return false
  for i in 0 ..< 32:
    if s[i] < o[i]:
      return true
    elif s[i] > o[i]:
      return false
  false

proc p256ValidPoint*(p65: openArray[byte]): bool =
  ## on the curve and not the point at infinity: a multiplication by 1 succeeds only for a valid point
  var one: array[32, byte]
  one[31] = 1
  p256Mul(p65, one)[0]

proc hmac*(kind: HashKind, key, msg: openArray[byte]): seq[byte] =
  var kc: HmacKeyContext
  var hc: HmacContext
  let vt = (
    case kind
    of hkSha256: addr sha256Vtable
    of hkSha384: addr sha384Vtable
    of hkSha512: addr sha512Vtable
  )
  hmacKeyInit(kc, vt, (if key.len > 0: unsafeAddr key[0] else: nil), csize_t(key.len))
  hmacInit(hc, kc, 0)
  if msg.len > 0:
    hmacUpdate(hc, unsafeAddr msg[0], csize_t(msg.len))
  result = newSeq[byte](
    case kind
    of hkSha256: 32
    of hkSha384: 48
    of hkSha512: 64
  )
  discard hmacOut(hc, addr result[0])

proc ctEqual*(a, b: openArray[byte]): bool =
  if a.len != b.len:
    return false
  var d = 0'u8
  for i in 0 ..< a.len:
    d = d or (a[i] xor b[i])
  d == 0

proc ecdsaSignDer*(priv32, digest32: openArray[byte]): seq[byte] =
  ## ECDSA P-256 over a 32-byte digest, ASN.1 DER (RFC 6979 nonce: deterministic).
  var sk = EcPrivateKey(curve: EC_secp256r1, x: unsafeAddr priv32[0], xlen: 32)
  let signer = ecdsaSignAsn1GetDefault()
  result = newSeq[byte](80)
  let n = signer(
    ecGetDefault(), addr sha256Vtable, unsafeAddr digest32[0], addr sk, addr result[0]
  )
  if n == 0:
    raise newException(ValueError, "signing failed")
  result.setLen int(n)

proc strictEcdsaDer(sig: openArray[byte]): bool =
  ## The one DER encoding of SEQUENCE { INTEGER r, INTEGER s } of P-256: short lengths, a positive INTEGER with no
  ## useless leading zero (BearSSL takes the others; they are other bytes for the same signature, so a signature could be changed unseen).
  if sig.len < 8 or sig.len > 72 or sig[0] != 0x30 or int(sig[1]) != sig.len - 2:
    return false
  var i = 2
  for _ in 0 .. 1:
    if i + 2 > sig.len or sig[i] != 0x02:
      return false
    let n = int(sig[i + 1])
    if n == 0 or n > 33 or i + 2 + n > sig.len:
      return false
    if sig[i + 2] >= 0x80:
      return false # negative
    if n > 1 and sig[i + 2] == 0 and sig[i + 3] < 0x80:
      return false # a leading zero that is not needed
    if n == 33 and sig[i + 2] != 0:
      return false
    i += 2 + n
  i == sig.len

proc ecdsaVerifyDer*(pub65, digest32, sig: openArray[byte]): bool =
  if pub65.len != 65 or digest32.len != 32 or sig.len == 0:
    return false
  if not strictEcdsaDer(sig):
    return false
  var pk = EcPublicKey(curve: EC_secp256r1, q: unsafeAddr pub65[0], qlen: 65)
  let v = ecdsaVrfyAsn1GetDefault()
  v(
    ecGetDefault(),
    unsafeAddr digest32[0],
    32,
    addr pk,
    unsafeAddr sig[0],
    csize_t(sig.len),
  ) == 1'u32

proc rawToDer*(raw: openArray[byte]): seq[byte] =
  ## ECDSA r||s (64 bytes) as ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
  proc integer(b: openArray[byte]): seq[byte] =
    var i = 0
    while i < b.len - 1 and b[i] == 0:
      inc i
    var v = @(b.toOpenArray(i, b.high))
    if v[0] >= 0x80:
      v.insert(0'u8, 0)
    @[0x02'u8, byte(v.len)] & v

  let body = integer(raw.toOpenArray(0, 31)) & integer(raw.toOpenArray(32, 63))
  @[0x30'u8, byte(body.len)] & body

proc derToRaw*(der: openArray[byte]): seq[byte] =
  ## ASN.1 DER ECDSA signature -> r||s (64 bytes); empty when it is not one
  var i = 0
  if der.len < 8 or der[0] != 0x30:
    return @[]
  var l = int(der[1])
  i = 2
  if l >= 0x80:
    if l != 0x81 or der.len < 3:
      return @[]
    l = int(der[2])
    i = 3
  if i + l != der.len:
    return @[]
  result = newSeq[byte](64)
  for part in 0 .. 1:
    if i + 2 > der.len or der[i] != 0x02:
      return @[]
    let n = int(der[i + 1])
    if n == 0 or i + 2 + n > der.len:
      return @[]
    var v = @(der.toOpenArray(i + 2, i + 1 + n))
    while v.len > 1 and v[0] == 0:
      v.delete(0)
    if v.len > 32:
      return @[]
    for k in 0 ..< v.len:
      result[part * 32 + 32 - v.len + k] = v[k]
    i += 2 + n
  if i != der.len:
    return @[]

# ---------------------------------------------------------------- ML-KEM-768 (FIPS 203), by the BearSSL fork (mlkem-native)

import bearssl/abi/bearssl_kem

const
  MlkemPublicLen* = MLKEM768_PUBLIC_LEN
  MlkemSecretLen* = MLKEM768_SECRET_LEN
  MlkemCtLen* = MLKEM768_CT_LEN
  MlkemSeedLen* = MLKEM768_SEED_LEN

proc mlkemKeyFromSeed*(seed64: openArray[byte]): (seq[byte], seq[byte]) =
  ## (encapsulation key of 1184 bytes, the secret of 2400 bytes) from the seed d||z of 64 bytes
  if seed64.len != MLKEM768_SEED_LEN:
    raise newException(ValueError, "an ML-KEM seed is 64 bytes")
  var work = newSeq[byte](MLKEM768_WORK_LEN)
  var pk = newSeq[byte](MLKEM768_PUBLIC_LEN)
  var sk = newSeq[byte](MLKEM768_SECRET_LEN)
  if mlkem768Keygen(
    addr work[0], csize_t(work.len), addr pk[0], addr sk[0], unsafeAddr seed64[0]
  ) != 1:
    raise newException(ValueError, "ML-KEM key generation failed")
  (pk, sk)

proc mlkemEncaps*(
    pk: openArray[byte], coins32: openArray[byte]
): (seq[byte], seq[byte]) =
  ## (ciphertext of 1088 bytes, shared secret of 32)
  if pk.len != MLKEM768_PUBLIC_LEN or coins32.len != 32:
    raise newException(
      ValueError, "an ML-KEM-768 public key is 1184 bytes and the coins 32"
    )
  var work = newSeq[byte](MLKEM768_WORK_LEN)
  var ct = newSeq[byte](MLKEM768_CT_LEN)
  var ss = newSeq[byte](32)
  if mlkem768Encaps(
    addr work[0],
    csize_t(work.len),
    addr ct[0],
    addr ss[0],
    unsafeAddr pk[0],
    unsafeAddr coins32[0],
  ) != 1:
    raise newException(ValueError, "ML-KEM encapsulation failed")
  (ct, ss)

proc mlkemDecaps*(sk, ct: openArray[byte]): seq[byte] =
  ## the shared secret; a ciphertext that is not the one of the key gives an unrelated secret (implicit rejection), not an error
  if sk.len != MLKEM768_SECRET_LEN or ct.len != MLKEM768_CT_LEN:
    raise newException(
      ValueError, "an ML-KEM-768 secret is 2400 bytes and a ciphertext 1088"
    )
  var work = newSeq[byte](MLKEM768_WORK_LEN)
  result = newSeq[byte](32)
  if mlkem768Decaps(
    addr work[0], csize_t(work.len), addr result[0], unsafeAddr ct[0], unsafeAddr sk[0]
  ) != 1:
    raise newException(ValueError, "ML-KEM decapsulation failed")

proc mlkemCheckPublic*(pk: openArray[byte]): bool =
  if pk.len != MLKEM768_PUBLIC_LEN:
    return false
  var work = newSeq[byte](MLKEM768_WORK_LEN)
  mlkem768CheckPublic(addr work[0], csize_t(work.len), unsafeAddr pk[0]) == 1
