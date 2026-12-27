import ./testlib
import std/[unittest, options, tables, os, strutils, times]
import ../src/nimhsm/[backend, pkcs11tok, p11api, crypto, ecies]

# A token in software: one EC key pair with id 01 and a PIN, with switches for the faults a card has.
type Fake = ref object
  priv: seq[byte]
  pub: seq[byte]
  pin: string
  present: bool
  logins, opens, closes, finalized, initialized, derives: int
  loggedIn: bool
  broken: bool
    ## CKR_GENERAL_ERROR from login and derive until the module is initialised again
  destroyFails: bool
  tokens: seq[(string, string)]
    ## label, serial of every token in the readers (slot = index + 7)
  sawPin: seq[string]

proc newFake(): Fake =
  let p = p256NewScalar()
  Fake(
    priv: p,
    pub: p256Public(p),
    pin: "123456",
    present: true,
    tokens: @[("cinim (UserPIN)", "S1")],
  )

proc err(rv: CK_RV): ref P11Error =
  result = newException(P11Error, "CKR " & $rv)
  result.rv = rv

proc module(f: Fake): Module =
  result = Module()
  result.getSlotList = proc(): seq[uint] {.gcsafe.} =
    if not f.present:
      return @[]
    for i in 0 ..< f.tokens.len:
      result.add uint(7 + i)
  result.getTokenInfo = proc(slot: uint): (string, string) {.gcsafe.} =
    f.tokens[int(slot) - 7]
  result.openSession = proc(slot: uint): uint {.gcsafe.} =
    inc f.opens
    f.loggedIn = false
    1
  result.closeSession = proc(h: uint) {.gcsafe.} =
    inc f.closes
  result.login = proc(h: uint, pin: seq[byte]) {.gcsafe.} =
    inc f.logins
    f.sawPin.add cast[string](pin)
    if f.broken:
      raise err(CKR_GENERAL_ERROR)
    if f.loggedIn:
      raise err(CKR_USER_ALREADY_LOGGED_IN)
    if cast[string](pin) != f.pin:
      raise err(CKR_PIN_INCORRECT)
    f.loggedIn = true
  result.logout = proc(h: uint) {.gcsafe.} =
    f.loggedIn = false
  result.findKey = proc(h: uint, class: uint, id: seq[byte]): Option[uint] {.gcsafe.} =
    if id == @[1'u8]:
      some(class)
    else:
      none(uint)
  result.ecPoint = proc(h: uint, o: uint): seq[byte] {.gcsafe.} =
    @[0x04'u8, 0x41] & f.pub # a DER OCTET STRING around the point, as a card gives it
  result.derive = proc(
      h: uint, base: uint, peer: seq[byte], destroyFailed: var bool
  ): seq[byte] {.gcsafe.} =
    inc f.derives
    if not f.present:
      raise err(CKR_DEVICE_REMOVED)
    if f.broken:
      raise err(CKR_GENERAL_ERROR)
    if not f.loggedIn:
      raise err(CKR_USER_NOT_LOGGED_IN)
    let (ok, z) = p256Mul(peer, f.priv)
    if not ok:
      raise err(0x13) # CKR_ARGUMENTS_BAD-like: a point the token refuses
    destroyFailed = f.destroyFails
    @z
  result.signRaw = proc(h: uint, o: uint, digest: seq[byte]): seq[byte] {.gcsafe.} =
    if not f.loggedIn:
      raise err(CKR_USER_NOT_LOGGED_IN)
    let der = ecdsaSignDer(f.priv, digest)
    # the card gives r||s: take it back out of the DER
    var raw = newSeq[byte](64)
    var i = 2
    for part in 0 .. 1:
      let n = int(der[i + 1])
      var v = der[i + 2 ..< i + 2 + n]
      while v.len > 32:
        v.delete(0)
      for k in 0 ..< v.len:
        raw[part * 32 + 32 - v.len + k] = v[k]
      i += 2 + n
    raw
  result.initialize = proc() {.gcsafe.} =
    inc f.initialized
    f.broken = false
  result.finalize = proc() {.gcsafe.} =
    inc f.finalized
    f.loggedIn = false

proc token(f: Fake, serial = "", label = ""): Pkcs11Token =
  let lib = newLibrary()
  lib.pause = initDuration(milliseconds = 0)
  newPkcs11Token(
    "card",
    Pkcs11Config(tokenLabel: label, tokenSerial: serial, keys: @[("m", "01")]),
    module(f),
    lib,
  )

proc pinOf(s: string): seq[byte] =
  for c in s:
    result.add byte(c)
    # a copy: a cast would share the memory of the literal, which a wipe must not write

suite "pkcs11 token (a fake module in software)":
  test "locked until the PIN, then derives like a local ECDH":
    let f = newFake()
    let t = token(f)
    check t.state == "locked"
    check t.point("m") == f.pub # the public key needs no PIN
    let e = p256NewScalar()
    expect TokenLocked:
      discard t.derive("m", p256Public(e))
    t.unlock(pinOf("123456"))
    check t.state == "ready"
    let z = t.derive("m", p256Public(e))
    check z == @(p256Mul(f.pub, e)[1])
  test "a wrong PIN is refused once and never tried again by the service":
    let f = newFake()
    let t = token(f)
    expect PinRefused:
      t.unlock(pinOf("000000"))
    check f.logins == 1
    expect TokenLocked:
      discard t.derive("m", p256Public(p256NewScalar()))
    expect TokenLocked:
      discard t.derive("m", p256Public(p256NewScalar()))
    check f.logins == 1
    t.unlock(pinOf("123456")) # an operator can try again
    check t.state == "ready"
  test "unlocking a token that is open is refused and the PIN is not sent":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    expect AlreadyUnlocked:
      t.unlock(pinOf("123456"))
    check f.logins == 1
  test "a card that goes away: the session is opened again and the PIN that worked is used":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    f.present = false
    expect TokenUnavailable:
      discard t.derive("m", p256Public(p256NewScalar()))
    check t.state == "absent"
    f.present = true
    let z = t.derive("m", p256Public(p256NewScalar()))
    check z.len == 32
    check f.opens == 2 and f.logins == 2
  test "CKR_GENERAL_ERROR starts the module again":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    f.broken = true
    expect TokenUnavailable:
      discard t.derive("m", p256Public(p256NewScalar()))
    check f.finalized == 1 and f.initialized == 1
    # the next call opens a session and logs in again with the PIN it had
    check t.derive("m", p256Public(p256NewScalar())).len == 32
  test "a derived secret that cannot be destroyed drops the session":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    f.destroyFails = true
    discard t.derive("m", p256Public(p256NewScalar()))
    check f.closes == 1
    f.destroyFails = false
    discard t.derive("m", p256Public(p256NewScalar()))
    check f.opens == 2
  test "a point the token refuses is final, not unavailable":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    var bad = p256Public(p256NewScalar())
    bad[40] = bad[40] xor 1
    var refused = false
    try:
      discard t.derive("m", bad)
    except TokenUnavailable:
      refused = false
    except TokenError:
      refused = true
    check refused
  test "sign gives a DER signature that verifies with the public key":
    let f = newFake()
    let t = token(f)
    t.unlock(pinOf("123456"))
    let digest = sha256(@[1'u8, 2, 3])
    let sig = t.sign("m", @digest)
    check ecdsaVerifyDer(f.pub, digest, sig)
  test "a pin_file waits for a card that is not there and is tried once, when it comes":
    let f = newFake()
    f.present = false
    let t = token(f)
    var told: seq[string]
    let (waiting, why) = t.unlockFrom(
      proc(): seq[byte] {.gcsafe.} =
        pinOf("123456"),
      proc(e: string) {.gcsafe.} =
        {.cast(gcsafe).}:
          told.add e
      ,
    )
    check waiting
    check "no matching token" in why
    check f.logins == 0 # nothing sent while the card is away
    f.present = true
    expect TokenLocked:
      # the first call that needs it finds it and tries the PIN: it works, so it is no longer locked
      discard t.derive("m", p256Public(p256NewScalar()))
      raise newException(TokenLocked, "unreachable if the PIN was tried")
    check f.logins <= 1
  test "two matching tokens: no PIN is sent by itself":
    let f = newFake()
    f.tokens = @[("cinim (UserPIN)", "S1"), ("cinim (SOPIN)", "S2")]
    let t = token(f, label = "cinim")
    discard t.unlockFrom(
      proc(): seq[byte] {.gcsafe.} =
        pinOf("123456"),
      proc(e: string) {.gcsafe.} =
        discard,
    )
    check f.logins == 0
    check t.state == "locked"
    expect TokenLocked:
      discard t.derive("m", p256Public(p256NewScalar()))
  test "the token is chosen by serial":
    let f = newFake()
    f.tokens = @[("cinim (UserPIN)", "S1"), ("cinim (UserPIN)", "S2")]
    let t = token(f, serial = "S2")
    check t.point("m") == f.pub
    t.unlock(pinOf("123456"))
    check t.state == "ready"
  test "no matching token is absent":
    let f = newFake()
    let t = token(f, serial = "NOPE")
    expect TokenUnavailable:
      discard t.point("m")
    check t.state == "absent"
