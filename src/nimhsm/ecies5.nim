## The sealed format `ecies5` of docs/design-pq-sealing.md of hsmgate (variant A): HPKE (RFC 9180, base mode) with the hybrid KEM
## MLKEM768-P256 of draft-ietf-hpke-pq (id 0x0050), HKDF-SHA256 and AES-256-GCM:
##
##   ecies5.<fingerprint>.<encapsulated key>.<ciphertext>      lowercase hexadecimal, exactly four parts
##
## The KEM: the shared secret is SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM768-P256"); ek_T is the P-256 point of the recipient,
## ct_T the ephemeral point, ss_T the ECDH result, (ct_PQ, ss_PQ) an ML-KEM-768 encapsulation. enc = ct_PQ || ct_T (1153 bytes).
## The HPKE public key is the ML-KEM encapsulation key (1184 bytes) || the P-256 point (65 bytes); the fingerprint is the SHA-256 of
## it. `info` is "hsmgate/ecies5|" || fingerprint (as the 64 hex digits); the additional data of the request is the additional data
## of HPKE. The P-256 private key stays on the token (one ECDH of the point ct_T); the ML-KEM secret is the seed of 64 bytes.
##
## STATUS: a proposal of hsmgate, not implemented there on 2026-12-14. The choices that its page leaves open (what the fingerprint
## covers, the exact `info`) are written here as above and must be agreed with hsmgate before data that matters is sealed.
import std/strutils
import ./[crypto, sha3, ecies]

const
  kemId = 0x0050'u16
  kdfId = 0x0001'u16
  aeadId = 0x0002'u16
  kemLabel = "MLKEM768-P256"
  encLen* = MlkemCtLen + 65

type PqKey* = object
  ## the ML-KEM part of a key version: the seed (the secret), and what it makes
  seed*: seq[byte]
  pk*: seq[byte]
  sk*: seq[byte]

proc pqKeyFromSeed*(seed: openArray[byte]): PqKey =
  let (pk, sk) = mlkemKeyFromSeed(seed)
  PqKey(seed: @seed, pk: pk, sk: sk)

proc wipe*(k: var PqKey) =
  for i in 0 ..< k.seed.len:
    k.seed[i] = 0
  for i in 0 ..< k.sk.len:
    k.sk[i] = 0

proc bytesOf(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc be16(x: uint16): seq[byte] =
  @[byte(x shr 8), byte(x and 255)]

proc suiteId(kem, aead: uint16): seq[byte] =
  bytesOf("HPKE") & be16(kem) & be16(kdfId) & be16(aead)

proc hkdfExtract(salt, ikm: seq[byte]): seq[byte] =
  hmac(hkSha256, (if salt.len == 0: newSeq[byte](32) else: salt), ikm)

proc hkdfExpand(prk, info: seq[byte], length: int): seq[byte] =
  var t: seq[byte]
  var counter = 1'u8
  while result.len < length:
    t = hmac(hkSha256, prk, t & info & @[counter])
    result.add t
    inc counter
  result.setLen length

proc labeledExtract(suite, salt: seq[byte], label: string, ikm: seq[byte]): seq[byte] =
  hkdfExtract(salt, bytesOf("HPKE-v1") & suite & bytesOf(label) & ikm)

proc labeledExpand(
    suite, prk: seq[byte], label: string, info: seq[byte], length: int
): seq[byte] =
  hkdfExpand(
    prk,
    be16(uint16(length)) & bytesOf("HPKE-v1") & suite & bytesOf(label) & info,
    length,
  )

proc kemSharedSecret(ssPq, ssT, ctT, ekT: seq[byte]): seq[byte] =
  @(sha3_256(ssPq & ssT & ctT & ekT & bytesOf(kemLabel)))

proc hpkeKeySchedule*(
    sharedSecret, info: seq[byte], kem, aead: uint16, keyLen: int
): (seq[byte], seq[byte]) =
  ## (key, base_nonce) of the base mode with no PSK, RFC 9180 section 5.1, for the suite (kem, HKDF-SHA256, aead). The program uses its own hybrid
  ## KEM and AES-256-GCM (`keySchedule`); the parameters are here so that the Wycheproof vectors of HPKE with the ML-KEM-768 KEM (id 0x0041)
  ## run through this same code.
  let suite = suiteId(kem, aead)
  let pskIdHash = labeledExtract(suite, @[], "psk_id_hash", @[])
  let infoHash = labeledExtract(suite, @[], "info_hash", info)
  let ksContext = @[0'u8] & pskIdHash & infoHash
  let secret = labeledExtract(suite, sharedSecret, "secret", @[])
  (
    labeledExpand(suite, secret, "key", ksContext, keyLen),
    labeledExpand(suite, secret, "base_nonce", ksContext, 12),
  )

proc keySchedule(sharedSecret, info: seq[byte]): (seq[byte], seq[byte]) =
  hpkeKeySchedule(sharedSecret, info, kemId, aeadId, 32)

proc publicKey*(pq: openArray[byte], p256Point: openArray[byte]): seq[byte] =
  @pq & @p256Point

proc fingerprint5*(pq, p256Point: openArray[byte]): string =
  toHex(sha256(publicKey(pq, p256Point)))

proc infoOf(fp: string): seq[byte] =
  bytesOf("hsmgate/ecies5|" & fp)

proc seal5*(pqPk, p256Point, plain, aad: openArray[byte]): string =
  ## anyone who has the public keys can seal: no token and no secret
  if not mlkemCheckPublic(pqPk):
    raise newException(ValueError, "invalid ML-KEM public key")
  let e = p256NewScalar()
  let ctT = p256Public(e)
  let (ok, ssT) = p256Mul(p256Point, e)
  if not ok:
    raise newException(ValueError, "invalid P-256 public key")
  let (ctPq, ssPq) = mlkemEncaps(pqPk, randomBytes(32))
  let ss = kemSharedSecret(ssPq, @ssT, ctT, @p256Point)
  let fp = fingerprint5(pqPk, p256Point)
  let (key, baseNonce) = keySchedule(ss, infoOf(fp))
  let ct = aesGcmSeal(key, baseNonce, aad, plain)
    # the sequence number is 0: the nonce is the base nonce
  "ecies5." & fp & "." & toHex(ctPq & ctT) & "." & toHex(ct)

type Derive5* = proc(peer: seq[byte]): seq[byte] {.gcsafe.}
  ## the token's ECDH with the point of the encapsulated key

proc open5*(
    text, pqHint: string,
    pq: PqKey,
    p256Point, aad: openArray[byte],
    derive: Derive5,
    plain: var seq[byte],
): OpenError =
  ## Opens a text of this key. wrong key when the fingerprint is not that of this ML-KEM key and this point (the token is not asked);
  ## damaged for everything else that does not open; the token's own failures are raised by `derive`.
  let parts = text.split('.')
  if parts.len != 4 or parts[0] != "ecies5":
    return oeDamaged
  let fp = fingerprint5(pq.pk, p256Point)
  if parts[1] != fp:
    return oeWrongKey
  var enc, ct: seq[byte]
  if not fromHex(parts[2], enc) or enc.len != encLen:
    return oeDamaged
  if not fromHex(parts[3], ct) or ct.len < 16:
    return oeDamaged
  let ctPq = enc[0 ..< MlkemCtLen]
  let ctT = enc[MlkemCtLen .. ^1]
  if ctT[0] != 4 or not p256ValidPoint(ctT):
    return oeDamaged # an invalid point must never reach the ECDH of a token
  let ssPq = mlkemDecaps(pq.sk, ctPq)
  let ssT = derive(ctT)
  let ss = kemSharedSecret(ssPq, ssT, ctT, @p256Point)
  let (key, baseNonce) = keySchedule(ss, infoOf(fp))
  if not aesGcmOpen(key, baseNonce, aad, ct, plain):
    return oeDamaged
  oeNone
