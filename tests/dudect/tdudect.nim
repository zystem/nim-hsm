## dudect: a statistical test of the timing of the crypto (https://eprint.iacr.org/2016/1123, the method; this is our own small
## implementation of it in Nim). One operation is timed with the cycle counter on two classes of input, in a random order; a
## Welch t-test over the two sets of times (the whole sets and several sets cut at percentiles, as dudect does) says whether the time
## depends on the class. |t| above 10 is a leak. Fixed against random is the usual choice: class 0 is one fixed secret, class 1 is a
## fresh random one.
##
##   tdudect list
##   tdudect CASE SECONDS      run for SECONDS (wall time, measured by the program itself), print one JSON line at the end
##
## The program says how long it really ran and how many measurements each class has. tools/dudect/run.py reads the line.
## `leaky-equal` (an early-exit comparison) is a control that MUST show a leak; `null` times the same operation on two classes that are the
## same distribution and must NOT.
import std/[os, monotimes, times, json, algorithm, math, strutils]
import ../../src/nimhsm/crypto

{.
  emit: """
#include <stdint.h>
#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
static inline uint64_t nimhsm_ticks(void) { _mm_lfence(); uint64_t t = __rdtsc(); _mm_lfence(); return t; }
#elif defined(__aarch64__)
static inline uint64_t nimhsm_ticks(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }
#else
#error "no cycle counter for this architecture"
#endif
"""
.}
proc ticks(): uint64 {.importc: "nimhsm_ticks", nodecl.}

const
  Chunk = 20000 # measurements prepared and taken in one round
  Cuts = 10 # tests on times cut at percentiles, besides the whole set

var rng = 0x9E3779B97F4A7C15'u64
proc next(): uint64 =
  rng = rng xor (rng shr 12)
  rng = rng xor (rng shl 25)
  rng = rng xor (rng shr 27)
  rng * 2685821657736338717'u64

proc fillRandom(p: ptr UncheckedArray[byte], n: int) =
  var i = 0
  while i < n:
    var w = next()
    for _ in 0 ..< 8:
      if i < n:
        (p[i] = byte(w and 0xff); inc i)
      w = w shr 8

type
  Case = object
    name: string
    inLen: int
    fix: proc(p: ptr UncheckedArray[byte]) # class 0 input
    rand: proc(p: ptr UncheckedArray[byte]) # class 1 input (default: random bytes)
    op: proc(p: ptr UncheckedArray[byte])
    # Extra classes, timed in the same chunks as classes 0 (fixed secret A) and 1 (random):
    nullPair: bool
      # class 2, random like class 1: the test of class 1 against class 2 is a null control of the same hour
    fixedB: bool
      # class 3, a second fixed secret B: the tests of A against B and of B against random say whether the difference is in the value or in the repeat

  Welch = object
    n: array[2, float]
    mean, m2: array[2, float]

proc push(w: var Welch, cls: int, x: float) =
  w.n[cls] += 1
  let d = x - w.mean[cls]
  w.mean[cls] += d / w.n[cls]
  w.m2[cls] += d * (x - w.mean[cls])

proc t(w: Welch): float =
  if w.n[0] < 2 or w.n[1] < 2:
    return 0
  let v0 = w.m2[0] / (w.n[0] - 1)
  let v1 = w.m2[1] / (w.n[1] - 1)
  let den = sqrt(v0 / w.n[0] + v1 / w.n[1])
  if den == 0:
    0.0
  else:
    (w.mean[0] - w.mean[1]) / den

proc fixed32b(p: ptr UncheckedArray[byte]) =
  for i in 0 ..< 32:
    p[i] = byte(0x33 + 5 * i) # below the order of P-256 too (the first byte is 0x33)

var sink {.volatile.}: byte
proc keep(b: openArray[byte]) =
  for x in b:
    sink = sink xor x

const pubA = [
  1'u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
  24, 25, 26, 27, 28, 29, 30, 31, 32,
]

proc fixed32(p: ptr UncheckedArray[byte]) =
  for i in 0 ..< 32:
    p[i] = byte(0x5a + i)

proc scalarOk(p: ptr UncheckedArray[byte]) =
  p[0] = p[0] and 0x7f # below the order of P-256

proc leakyEqual(a, b: openArray[byte]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i] != b[i]:
      return false
  true

# ML-KEM decaps: both classes use the same public part (the encapsulation key, so the same rho, from which the matrix is sampled in a time
# that depends on rho) and the same ciphertext, which was made for key 0. Class 0 has the right secret part dk, so the re-encryption matches;
# class 1 has the dk of another key, so it does not and the implicit rejection is taken. The two paths must take the same time.
var mkSk: array[2, seq[byte]]
var mkCt: seq[byte]
proc mlkemPrepare() =
  var keys: array[2, (seq[byte], seq[byte])]
  for k in 0 ..< 2:
    var seed = newSeq[byte](64)
    for i in 0 ..< 64:
      seed[i] = byte(i * 7 + k * 101 + 3)
    keys[k] = mlkemKeyFromSeed(seed)
  var coins = newSeq[byte](32)
  for i in 0 ..< 32:
    coins[i] = byte(i)
  mkCt = mlkemEncaps(keys[0][0], coins)[0]
  mkSk[0] = keys[0][1]
  mkSk[1] = keys[0][1]
  for i in 0 ..< 1152:
    mkSk[1][i] = keys[1][1][i]
    # dk = the first 1152 bytes of the secret key: dk || ek || H(ek) || z

proc cases(): seq[Case] =
  mlkemPrepare()
  let nonce12 = @[1'u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
  let nonce24 = @[
    1'u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    23, 24,
  ]
  let aad = @[9'u8, 8, 7, 6]
  let msg = @[7'u8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]
  let peer = p256Public(@pubA)
  let digest = sha256(@msg)
  @[
    Case(
      name: "leaky-equal",
      inLen: 32,
      fix: proc(p: ptr UncheckedArray[byte]) =
        (;
          for i in 0 ..< 32:
            p[i] = pubA[i]
        ),
      op: proc(p: ptr UncheckedArray[byte]) =
        sink = byte(leakyEqual(toOpenArray(p, 0, 31), pubA)),
    ),
    Case(
      name: "null",
      inLen: 32,
      fix: proc(p: ptr UncheckedArray[byte]) =
        fillRandom(p, 32),
      op: proc(p: ptr UncheckedArray[byte]) =
        sink = byte(ctEqual(toOpenArray(p, 0, 31), pubA)),
    ),
    Case(
      name: "ct-equal",
      inLen: 32,
      fix: proc(p: ptr UncheckedArray[byte]) =
        (;
          for i in 0 ..< 32:
            p[i] = pubA[i]
        ),
      op: proc(p: ptr UncheckedArray[byte]) =
        sink = byte(ctEqual(toOpenArray(p, 0, 31), pubA)),
    ),
    Case(
      name: "hmac-sha256",
      inLen: 32,
      fix: fixed32,
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(hmac(hkSha256, toOpenArray(p, 0, 31), msg)),
    ),
    # nullPair: the control of this case in the same hour (the long runs of 2026-12-23 .. 12-31 had it above 10 with a changing sign and cut;
    # a control timed in another hour cannot show the noise of this one)
    Case(
      name: "hkdf-sha256",
      inLen: 32,
      nullPair: true,
      fixedB: true,
      fix: fixed32,
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(hkdf(hkSha256, toOpenArray(p, 0, 31), nonce12, aad, 48)),
    ),
    Case(
      name: "aes-gcm-seal",
      inLen: 32,
      fix: fixed32,
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(aesGcmSeal(toOpenArray(p, 0, 31), nonce12, aad, msg)),
    ),
    Case(
      name: "xchacha20-poly1305-seal",
      inLen: 32,
      fix: fixed32,
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(xchachaSeal(toOpenArray(p, 0, 31), nonce24, aad, msg)),
    ),
    Case(
      name: "p256-public",
      inLen: 32,
      fix: fixed32,
      rand: proc(p: ptr UncheckedArray[byte]) =
        (fillRandom(p, 32); scalarOk(p)),
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(p256Public(toOpenArray(p, 0, 31))),
    ),
    Case(
      name: "p256-ecdh",
      inLen: 32,
      fix: fixed32,
      rand: proc(p: ptr UncheckedArray[byte]) =
        (fillRandom(p, 32); scalarOk(p)),
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(p256Mul(peer, toOpenArray(p, 0, 31))[1]),
    ),
    Case(
      name: "ecdsa-sign",
      inLen: 32,
      nullPair: true,
      fix: fixed32,
      rand: proc(p: ptr UncheckedArray[byte]) =
        (fillRandom(p, 32); scalarOk(p)),
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(ecdsaSignDer(toOpenArray(p, 0, 31), digest)),
    ),
    Case(
      name: "mlkem-decaps",
      inLen: 1,
      fix: proc(p: ptr UncheckedArray[byte]) =
        p[0] = 0,
      rand: proc(p: ptr UncheckedArray[byte]) =
        p[0] = 1,
      op: proc(p: ptr UncheckedArray[byte]) =
        keep(mlkemDecaps(mkSk[int(p[0])], mkCt)),
    ),
    Case(
      name: "mlkem-keygen",
      inLen: 64,
      fix: proc(p: ptr UncheckedArray[byte]) =
        (;
          for i in 0 ..< 64:
            p[i] = byte(i + 1)
        ),
      op: proc(p: ptr UncheckedArray[byte]) =
        (let (pk, sk) = mlkemKeyFromSeed(toOpenArray(p, 0, 63)); keep(pk); keep(sk)),
    ),
  ]

proc measure(c: Case, seconds: float): JsonNode =
  let width = max(c.inLen, 1)
  var inputs = newSeq[byte](Chunk * width)
  var cls = newSeq[uint8](Chunk)
  var dt = newSeq[uint64](Chunk)
  var tests: array[Cuts + 1, Welch]
  # the tests of pairs of the extra classes, each with its cuts: (name, class a, class b); class a is index 0 of the test, class b index 1
  var pairs: seq[(string, int, int)]
  var classes: seq[int] = @[0, 1]
  if c.nullPair:
    classes.add 2
    pairs.add ("null", 1, 2)
  if c.fixedB:
    classes.add 3
    pairs.add ("ab", 0, 3)
    pairs.add ("br", 3, 1)
  var ptests = newSeq[array[Cuts + 1, Welch]](pairs.len)
  var cut: array[Cuts, float] # the cuts (in ticks), from the first chunk
  var haveCuts = false
  let randFn =
    if c.rand != nil:
      c.rand
    else:
      (
        proc(p: ptr UncheckedArray[byte]) =
          fillRandom(p, c.inLen)
      )
  let start = getMonoTime()
  var rounds = 0
  while true:
    let base = cast[ptr UncheckedArray[byte]](addr inputs[0])
    for i in 0 ..< Chunk:
      cls[i] = uint8(classes[int((next() shr 11) mod uint64(classes.len))])
      let p = cast[ptr UncheckedArray[byte]](addr base[i * width])
      if cls[i] == 0:
        c.fix(p)
      elif cls[i] == 3:
        fixed32b(p)
      else:
        randFn(p)
    for i in 0 ..< Chunk:
      let p = cast[ptr UncheckedArray[byte]](addr base[i * width])
      let t0 = ticks()
      c.op(p)
      let t1 = ticks()
      dt[i] = t1 - t0
    if not haveCuts:
      var s = dt
      s.sort()
      for k in 0 ..< Cuts:
        # percentiles 1 - 0.5^(10 (k+1) / Cuts): the lower part of the times, as dudect does
        let q = 1.0 - pow(0.5, 10.0 * float(k + 1) / float(Cuts))
        cut[k] = float(s[min(Chunk - 1, int(q * float(Chunk)))])
      haveCuts = true
      inc rounds
      continue # the first chunk only sets the cuts: it is not counted
    for i in 0 ..< Chunk:
      let x = float(dt[i])
      let k = int(cls[i])
      if k < 2:
        tests[0].push(k, x)
        for j in 0 ..< Cuts:
          if x < cut[j]:
            tests[j + 1].push(k, x)
      for q in 0 ..< pairs.len:
        let side =
          if k == pairs[q][1]:
            0
          elif k == pairs[q][2]:
            1
          else:
            -1
        if side >= 0:
          ptests[q][0].push(side, x)
          for j in 0 ..< Cuts:
            if x < cut[j]:
              ptests[q][j + 1].push(side, x)
    inc rounds
    if float((getMonoTime() - start).inNanoseconds) / 1e9 >= seconds:
      break
  let elapsed = float((getMonoTime() - start).inNanoseconds) / 1e9
  var tmax = 0.0
  var which = 0
  for j in 0 .. Cuts:
    if abs(t(tests[j])) > abs(tmax):
      (tmax = t(tests[j]); which = j)
  result = %*{
    "case": c.name,
    "elapsed_s": elapsed,
    "n0": int(tests[0].n[0]),
    "n1": int(tests[0].n[1]),
    "t_raw": t(tests[0]),
    "t_max": tmax,
    "t_max_test": which,
    "mean0": tests[0].mean[0],
    "mean1": tests[0].mean[1],
  }
  for q in 0 ..< pairs.len:
    var pmax = 0.0
    var pwhich = 0
    for j in 0 .. Cuts:
      if abs(t(ptests[q][j])) > abs(pmax):
        (pmax = t(ptests[q][j]); pwhich = j)
    let nm = pairs[q][0]
    result[nm & "_t_raw"] = %t(ptests[q][0])
    result[nm & "_t_max"] = %pmax
    result[nm & "_t_max_test"] = %pwhich
    result[nm & "_mean0"] = %ptests[q][0].mean[0]
    result[nm & "_mean1"] = %ptests[q][0].mean[1]
    result[nm & "_n"] = %int(ptests[q][0].n[0])

when isMainModule:
  if paramCount() == 1 and paramStr(1) == "list":
    for c in cases():
      echo c.name
    quit 0
  if paramCount() != 2:
    quit "usage: tdudect list | tdudect CASE SECONDS", 2
  for c in cases():
    if c.name == paramStr(1):
      echo $measure(c, parseFloat(paramStr(2)))
      quit 0
  quit "unknown case", 2
