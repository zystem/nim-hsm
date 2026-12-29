## A token behind a PKCS#11 module (a card, an HSM). Port of internal/backend/pkcs11.go and
## library.go of hsmgate: one login, one try of the PIN, a session that is opened again when the
## card goes away, a module that is started again when it answers CKR_GENERAL_ERROR.
import std/[locks, tables, strutils, options, monotimes, times, os, posix]
import ./[backend, p11api, util, ecies, crypto]

type
  ## the part of a module that is used; the real one is made by `realModule`, tests make a fake
  Module* = ref object
    getSlotList*: proc(): seq[uint] {.gcsafe.}
    getTokenInfo*: proc(slot: uint): (string, string) {.gcsafe.} ## label, serial
    openSession*: proc(slot: uint): uint {.gcsafe.}
    closeSession*: proc(h: uint) {.gcsafe.}
    login*: proc(h: uint, pin: seq[byte]) {.gcsafe.}
    logout*: proc(h: uint) {.gcsafe.}
    findKey*: proc(h: uint, class: uint, id: seq[byte]): Option[uint] {.gcsafe.}
    ecPoint*: proc(h: uint, o: uint): seq[byte] {.gcsafe.}
    derive*: proc(
      h: uint, base: uint, peer: seq[byte], destroyFailed: var bool
    ): seq[byte] {.gcsafe.}
    signRaw*: proc(h: uint, o: uint, digest: seq[byte]): seq[byte] {.gcsafe.}
    initialize*: proc() {.gcsafe.}
    finalize*: proc() {.gcsafe.}

  Library* = ref object
    lock: Lock
    cond: Cond
    active: int
    restarting: bool
    gen: uint64
    last: MonoTime
    pause*: Duration

  Pkcs11Config* = object
    module*, tokenLabel*, tokenSerial*: string
    keys*: seq[(string, string)]

  Core = ref object
    cfg: Pkcs11Config
    m: Module
    lib: Library
    mu: Lock
    slot: uint
    sh: uint
    open, loggedIn, refused, absent, closed, ambiguous, broken: bool
    pin: seq[byte]
    epoch: uint64
    gen: uint64
    source: proc(): seq[byte] {.gcsafe.} ## reads a PIN that waits for the token
    waiting: bool ## a PIN waits: false once it was tried
    tried: proc(e: string) {.gcsafe.} ## told how that try ended ("" ok)
    look: Duration

  Pkcs11Token* = ref object of Tok
    core: Core
    keys: Table[string, string]
    points: Table[string, seq[byte]]
    pepoch: uint64
    pmu: Lock

const restartPause = initDuration(seconds = 1)

proc newLibrary*(): Library =
  result = Library(pause: restartPause)
  initLock(result.lock)
  initCond(result.cond)

var libs: Table[string, Library]
var libsLock: Lock
initLock(libsLock)

proc libraryOfModule*(module: string): Library =
  {.cast(gcsafe).}:
    acquire(libsLock)
    defer:
      release(libsLock)
    var names = @[module]
    if '/' in module:
      var st: Stat
      if stat(module.cstring, st) == 0:
        names.add "file " & $st.st_dev & ":" & $st.st_ino
    var l: Library
    for n in names:
      if n in libs:
        (l = libs[n]; break )
    if l == nil:
      l = newLibrary()
    for n in names:
      libs[n] = l
    l

proc isBroken(rv: CK_RV): bool =
  rv == CKR_GENERAL_ERROR or rv == CKR_CRYPTOKI_NOT_INITIALIZED

proc libEnter(c: Core) =
  let l = c.lib
  acquire(l.lock)
  while l.restarting:
    wait(l.cond, l.lock)
  if c.gen != l.gen:
    # a session of an earlier start of the module is forgotten without being closed
    if c.open:
      c.open = false
      c.loggedIn = false
      inc c.epoch
    c.gen = l.gen
  inc l.active
  release(l.lock)

proc libRestart(l: Library, m: Module, seen: uint64) =
  acquire(l.lock)
  if l.gen != seen or (getMonoTime() - l.last) < l.pause:
    release(l.lock)
    return
  l.restarting = true
  while l.active > 0:
    wait(l.cond, l.lock)
  try:
    try:
      m.finalize()
    except CatchableError as e:
      stderr.writeLine "nimhsm: pkcs11: finalize before a restart failed: " & e.msg
    try:
      m.initialize()
    except CatchableError as e:
      stderr.writeLine "nimhsm: pkcs11: initialize after a restart failed: " & e.msg
  finally:
    inc l.gen
    l.last = getMonoTime()
    l.restarting = false
    broadcast(l.cond)
    release(l.lock)

proc libLeave(c: Core) =
  let l = c.lib
  acquire(l.lock)
  dec l.active
  broadcast(l.cond)
  release(l.lock)
  if c.broken:
    c.broken = false
    libRestart(l, c.m, c.gen)

template guarded(c: Core, body: untyped) =
  acquire(c.mu)
  libEnter(c)
  try:
    body
  finally:
    libLeave(c)
    release(c.mu)

proc note(c: Core, e: ref P11Error) =
  if isBroken(e.rv):
    c.broken = true

proc unavail(e: ref Exception): ref TokenUnavailable =
  newException(TokenUnavailable, "token unavailable: " & e.msg)

proc dropSession(c: Core) =
  if c.open:
    try:
      c.m.closeSession(c.sh)
    except CatchableError as e:
      stderr.writeLine "nimhsm: pkcs11: closing a session failed: " & e.msg
  c.open = false
  c.loggedIn = false
  inc c.epoch

proc login(c: Core, pin: seq[byte]) =
  c.waiting = false # a PIN has reached the token: one that waits is not tried after it
  try:
    c.m.login(c.sh, pin)
    c.loggedIn = true
    c.pin = pin
  except P11Error as e:
    case e.rv
    of CKR_USER_ALREADY_LOGGED_IN:
      c.loggedIn = true # the token did not look at this PIN: it is not kept
    of CKR_PIN_INCORRECT, CKR_PIN_LOCKED, CKR_PIN_LEN_RANGE:
      c.refused = true
      wipe(c.pin)
      c.pin = @[]
      raise newException(PinRefused, "the token refused the PIN: " & e.msg)
    else:
      note(c, e)
      dropSession(c)
      raise unavail(e)

proc labelMatches(want, got: string): bool =
  want == "" or got == want or got.startsWith(want & " ")

proc tryWaiting(c: Core) =
  let read = c.source
  c.waiting = false
  var err = ""
  var unavailableErr: ref TokenUnavailable
  try:
    var pin = read()
    try:
      login(c, pin)
    finally:
      wipe(pin)
  except TokenUnavailable as e:
    (err = e.msg; unavailableErr = e)
  except CatchableError as e:
    err = e.msg
  if c.tried != nil:
    c.tried(err)
  if unavailableErr != nil:
    raise unavailableErr

proc ensureSession(c: Core) =
  if c.open:
    return
  if c.closed:
    raise newException(
      TokenUnavailable,
      "token unavailable: the token was retired by a reload or a shutdown",
    )
  var slots: seq[uint]
  try:
    slots = c.m.getSlotList()
  except P11Error as e:
    note(c, e)
    raise unavail(e)
  var found: seq[(uint, string)]
  for s in slots:
    try:
      let (label, serial) = c.m.getTokenInfo(s)
      if (c.cfg.tokenSerial != "" and serial == c.cfg.tokenSerial) or
          (c.cfg.tokenSerial == "" and labelMatches(c.cfg.tokenLabel, label)):
        found.add (s, label)
    except P11Error as e:
      note(c, e)
  if found.len == 0:
    c.absent = true
    raise newException(
      TokenUnavailable, "token unavailable: no matching token in the reader"
    )
  # reduce several matches by the label where that is possible (one card with two PINs; an exact label before one with something added)
  if c.cfg.tokenLabel != "":
    for keep in [0, 1]:
      var some: seq[(uint, string)]
      for f in found:
        if (keep == 0 and labelMatches(c.cfg.tokenLabel, f[1])) or
            (keep == 1 and f[1] == c.cfg.tokenLabel):
          some.add f
      if some.len > 0:
        found = some
  c.slot = found[0][0]
  c.ambiguous = found.len > 1
  try:
    c.sh = c.m.openSession(c.slot)
  except P11Error as e:
    note(c, e)
    raise unavail(e)
  c.open = true
  c.absent = false
  c.loggedIn = false
  inc c.epoch
  if c.ambiguous:
    return # open for the public keys; a PIN is given only by an operator
  if c.pin.len > 0 and not c.refused:
    login(c, c.pin)
    return
  if c.waiting:
    tryWaiting(c)

proc sessionErr(c: Core, e: ref P11Error): ref Exception =
  note(c, e)
  for code in [
    CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID, CKR_USER_NOT_LOGGED_IN,
    CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_DEVICE_ERROR,
    CKR_TOKEN_NOT_RECOGNIZED, CKR_DEVICE_MEMORY, CKR_GENERAL_ERROR,
    CKR_CRYPTOKI_NOT_INITIALIZED,
  ]:
    if e.rv == code:
      if e.rv == CKR_DEVICE_REMOVED or e.rv == CKR_TOKEN_NOT_PRESENT:
        c.absent = true
      dropSession(c)
      return unavail(e)
  e

proc lockedError(c: Core): ref Exception =
  if c.ambiguous:
    dropSession(c)
    return newException(
      TokenLocked,
      "token unavailable: locked: more than one token matches, so no PIN is sent by itself: set token_serial (or the full token_label)",
    )
  newException(TokenLocked, "token unavailable: locked")

proc newCore(cfg: Pkcs11Config, m: Module, lib: Library): Core =
  result = Core(cfg: cfg, m: m, lib: lib, look: initDuration(seconds = 3))
  initLock(result.mu)

proc newPkcs11Token*(
    name: string, cfg: Pkcs11Config, m: Module, lib: Library = nil
): Pkcs11Token =
  var keys = initTable[string, string]()
  for (l, id) in cfg.keys:
    keys[l] = id
  result = Pkcs11Token(
    name: name,
    core: newCore(
      cfg,
      m,
      if lib == nil:
        newLibrary()
      else:
        lib,
    ),
    keys: keys,
  )
  initLock(result.pmu)

proc view*(t: Pkcs11Token, keys: seq[(string, string)]): Pkcs11Token =
  ## another view of the same token with its own label -> CKA_ID map: the session, the login and the PIN are shared
  result = Pkcs11Token(name: t.name, core: t.core)
  for (l, id) in keys:
    result.keys[l] = id
  initLock(result.pmu)

proc sameToken*(t: Pkcs11Token, cfg: Pkcs11Config): bool =
  t.core.cfg.module == cfg.module and t.core.cfg.tokenLabel == cfg.tokenLabel and
    t.core.cfg.tokenSerial == cfg.tokenSerial

proc hexBytes(s: string): Option[seq[byte]] =
  var b: seq[byte]
  if fromHex(s, b):
    some b
  else:
    none(seq[byte])

proc findKey(t: Pkcs11Token, label: string, class: uint): uint =
  let c = t.core
  if label notin t.keys:
    raise newException(TokenError, "no key " & label)
  let id = hexBytes(t.keys[label])
  if id.isNone:
    raise newException(TokenError, "key " & label & ": id is not hex")
  try:
    let o = c.m.findKey(c.sh, class, id.get)
    if o.isNone:
      raise
        newException(TokenError, "the token has no such key (id " & t.keys[label] & ")")
    o.get
  except P11Error as e:
    raise sessionErr(c, e)

method state*(t: Pkcs11Token): string =
  let c = t.core
  acquire(c.mu)
  defer:
    release(c.mu)
  if c.absent:
    "absent"
  elif not c.loggedIn:
    "locked"
  else:
    "ready"

method point*(t: Pkcs11Token, label: string): seq[byte] =
  let c = t.core
  guarded(c):
    acquire(t.pmu)
    defer:
      release(t.pmu)
    if t.pepoch != c.epoch:
      (t.points = initTable[string, seq[byte]](); t.pepoch = c.epoch)
      # a new session: the card may be another one
    if label in t.points:
      return t.points[label]
    ensureSession(c)
    if t.pepoch != c.epoch:
      (t.points = initTable[string, seq[byte]](); t.pepoch = c.epoch)
    let o = findKey(t, label, uint(CKO_PUBLIC_KEY))
    var pt: seq[byte]
    try:
      pt = c.m.ecPoint(c.sh, o)
    except P11Error as e:
      raise sessionErr(c, e)
    # CKA_EC_POINT is a DER OCTET STRING around the point (04 41 04 ...); some modules give the point itself
    if pt.len == 67 and pt[0] == 0x04 and pt[1] == 0x41:
      pt = pt[2 .. ^1]
    if pt.len != 65 or pt[0] != 0x04:
      raise
        newException(TokenError, "key " & label & " is not an uncompressed P-256 point")
    t.points[label] = pt
    result = pt

proc usable(c: Core) =
  if c.refused:
    raise newException(
      TokenLocked,
      "token unavailable: locked: the token refused the PIN (not tried again; an operator must unlock)",
    )
  ensureSession(c)
  if not c.loggedIn:
    raise lockedError(c)

method derive*(t: Pkcs11Token, label: string, peer: seq[byte]): seq[byte] =
  let c = t.core
  guarded(c):
    usable(c)
    let o = findKey(t, label, uint(CKO_PRIVATE_KEY))
    var destroyFailed = false
    try:
      result = c.m.derive(c.sh, o, peer, destroyFailed)
    except P11Error as e:
      let x = sessionErr(c, e)
      if x of TokenUnavailable:
        raise x
      raise newException(TokenError, "the token refused the point: " & e.msg)
    if destroyFailed:
      dropSession(c)
      # a derived secret that cannot be destroyed is not left in a session that stays open
    if result.len != 32:
      raise newException(
        TokenUnavailable,
        "token unavailable: the token gave a shared secret of " & $result.len &
          " bytes, not 32",
      )

method sign*(t: Pkcs11Token, label: string, digest: seq[byte]): seq[byte] =
  if digest.len != 32:
    raise newException(TokenError, "the digest must be 32 bytes")
  let c = t.core
  guarded(c):
    usable(c)
    let o = findKey(t, label, uint(CKO_PRIVATE_KEY))
    var raw: seq[byte]
    try:
      raw = c.m.signRaw(c.sh, o, digest)
    except P11Error as e:
      raise sessionErr(c, e)
    if raw.len != 64:
      raise newException(
        TokenError, "the token gave a signature of " & $raw.len & " bytes, not 64"
      )
    result = rawToDer(raw)

method unlock*(t: Pkcs11Token, pin: seq[byte]) =
  ## one attempt; after a refusal the service stays locked until an operator calls this again
  let c = t.core
  guarded(c):
    c.refused = false
    # the PIN of the operator is the one that is tried: a PIN that waits must not go first
    let wasWaiting = c.waiting
    c.waiting = false
    try:
      ensureSession(c)
    except CatchableError:
      c.waiting = wasWaiting
      raise
    if c.loggedIn:
      raise newException(AlreadyUnlocked, "the token is already unlocked")
    login(c, pin)

proc stopWaiting*(t: Pkcs11Token) =
  let c = t.core
  acquire(c.mu)
  c.waiting = false
  release(c.mu)

proc close*(t: Pkcs11Token) =
  let c = t.core
  guarded(c):
    c.closed = true
    c.waiting = false
    if c.open:
      try:
        c.m.logout(c.sh)
      except CatchableError as e:
        stderr.writeLine "nimhsm: pkcs11: logout failed: " & e.msg
      dropSession(c)
    wipe(c.pin)
    c.pin = @[]

proc lookForToken(c: Core): bool =
  guarded(c):
    if not c.waiting or c.closed:
      return false
    if c.ambiguous and not c.loggedIn:
      dropSession(c) # look again: the other token may be gone
    try:
      ensureSession(c)
    except CatchableError:
      return c.waiting # the token not being there is what is waited for
    return c.waiting

proc watch(c: Core) {.thread.} =
  {.cast(gcsafe).}:
    while true:
      var waited = 0
      let ms = int(c.look.inMilliseconds)
      while waited < ms:
        sleep(50)
        waited += 50
        acquire(c.mu)
        let stop = c.closed or not c.waiting
        release(c.mu)
        if stop:
          return
      if not lookForToken(c):
        return

proc unlockFrom*(
    t: Pkcs11Token, read: proc(): seq[byte] {.gcsafe.}, done: proc(e: string) {.gcsafe.}
): (bool, string) =
  ## Logs in with the PIN that `read` gives, once: now if the token is there, otherwise when it is first seen
  ## (looked for every few seconds, and by each call that needs it). The PIN is read at that moment and not again.
  ## Returns (waiting, why the token was not unlocked now).
  let c = t.core
  var waiting = false
  var why = ""
  var triedResult = ""
  guarded(c):
    c.source = read
    c.waiting = true
    c.tried = proc(e: string) {.gcsafe.} =
      triedResult = e
    try:
      ensureSession(c)
    except CatchableError as e:
      why = e.msg
    if not c.waiting:
      c.tried = nil
      return (false, triedResult)
    if why == "" and c.ambiguous:
      why =
        "more than one token matches, so no PIN is sent by itself: set token_serial (or the full token_label)"
    c.tried = done
    waiting = true
    var th = create(Thread[Core])
    createThread(th[], watch, c)
  (waiting, why)

# ------------------------------------------------------------------ the real module

proc realModule*(path: string): Module =
  let lib = loadModule(path)
  let fl = lib.fl
  proc chk(rv: CK_RV, what: string) {.gcsafe.} =
    if rv != CKR_OK:
      raiseRv(rv, what)

  result = Module()
  result.initialize = proc() {.gcsafe.} =
    let rv = fl.C_Initialize(nil)
    if rv != CKR_OK and rv != CKR_CRYPTOKI_ALREADY_INITIALIZED:
      raiseRv(rv, "C_Initialize")
  result.finalize = proc() {.gcsafe.} =
    chk(fl.C_Finalize(nil), "C_Finalize")
  result.getSlotList = proc(): seq[uint] {.gcsafe.} =
    var n: CK_ULONG
    chk(fl.C_GetSlotList(1, nil, addr n), "C_GetSlotList")
    if n == 0:
      return @[]
    var ids = newSeq[CK_SLOT_ID](int(n))
    chk(fl.C_GetSlotList(1, addr ids[0], addr n), "C_GetSlotList")
    for i in 0 ..< int(n):
      result.add uint(ids[i])
  result.getTokenInfo = proc(slot: uint): (string, string) {.gcsafe.} =
    var info: CK_TOKEN_INFO
    chk(fl.C_GetTokenInfo(CK_SLOT_ID(slot), addr info), "C_GetTokenInfo")
    (labelOf(info), serialOf(info))
  result.openSession = proc(slot: uint): uint {.gcsafe.} =
    var h: CK_SESSION_HANDLE
    chk(
      fl.C_OpenSession(CK_SLOT_ID(slot), CKF_SERIAL_SESSION, nil, nil, addr h),
      "C_OpenSession",
    )
    uint(h)
  result.closeSession = proc(h: uint) {.gcsafe.} =
    chk(fl.C_CloseSession(CK_SESSION_HANDLE(h)), "C_CloseSession")
  result.login = proc(h: uint, pin: seq[byte]) {.gcsafe.} =
    chk(
      fl.C_Login(
        CK_SESSION_HANDLE(h),
        CKU_USER,
        (if pin.len > 0: unsafeAddr pin[0] else: nil),
        CK_ULONG(pin.len),
      ),
      "C_Login",
    )
  result.logout = proc(h: uint) {.gcsafe.} =
    chk(fl.C_Logout(CK_SESSION_HANDLE(h)), "C_Logout")
  result.findKey = proc(h: uint, class: uint, id: seq[byte]): Option[uint] {.gcsafe.} =
    var cls = culong(class)
    var tmpl = [
      CK_ATTRIBUTE(
        attrType: CKA_CLASS, pValue: addr cls, ulValueLen: CK_ULONG(sizeof(culong))
      ),
      CK_ATTRIBUTE(
        attrType: CKA_ID,
        pValue: (if id.len > 0: unsafeAddr id[0] else: nil),
        ulValueLen: CK_ULONG(id.len),
      ),
    ]
    chk(
      fl.C_FindObjectsInit(CK_SESSION_HANDLE(h), addr tmpl[0], 2), "C_FindObjectsInit"
    )
    var obj: CK_OBJECT_HANDLE
    var n: CK_ULONG
    let rv = fl.C_FindObjects(CK_SESSION_HANDLE(h), addr obj, 1, addr n)
    discard fl.C_FindObjectsFinal(CK_SESSION_HANDLE(h))
    chk(rv, "C_FindObjects")
    if n == 0:
      none(uint)
    else:
      some uint(obj)
  proc getValue(h: uint, o: uint, attr: CK_ATTRIBUTE_TYPE): seq[byte] {.gcsafe.} =
    var a = CK_ATTRIBUTE(attrType: attr, pValue: nil, ulValueLen: 0)
    chk(
      fl.C_GetAttributeValue(CK_SESSION_HANDLE(h), CK_OBJECT_HANDLE(o), addr a, 1),
      "C_GetAttributeValue",
    )
    result = newSeq[byte](int(a.ulValueLen))
    if result.len == 0:
      return
    a.pValue = addr result[0]
    chk(
      fl.C_GetAttributeValue(CK_SESSION_HANDLE(h), CK_OBJECT_HANDLE(o), addr a, 1),
      "C_GetAttributeValue",
    )
    result.setLen int(a.ulValueLen)

  result.ecPoint = proc(h: uint, o: uint): seq[byte] {.gcsafe.} =
    getValue(h, o, CKA_EC_POINT)
  result.derive = proc(
      h: uint, base: uint, peer: seq[byte], destroyFailed: var bool
  ): seq[byte] {.gcsafe.} =
    var params = CK_ECDH1_DERIVE_PARAMS(
      kdf: CKD_NULL,
      ulSharedDataLen: 0,
      pSharedData: nil,
      ulPublicDataLen: CK_ULONG(peer.len),
      pPublicData: unsafeAddr peer[0],
    )
    var mech = CK_MECHANISM(
      mechanism: CKM_ECDH1_DERIVE,
      pParameter: addr params,
      ulParameterLen: CK_ULONG(sizeof(params)),
    )
    var cls = CKO_SECRET_KEY
    var kt = CKK_GENERIC_SECRET
    var f: uint8 = 0
    var t: uint8 = 1
    var tmpl = [
      CK_ATTRIBUTE(
        attrType: CKA_CLASS, pValue: addr cls, ulValueLen: CK_ULONG(sizeof(culong))
      ),
      CK_ATTRIBUTE(
        attrType: CKA_KEY_TYPE, pValue: addr kt, ulValueLen: CK_ULONG(sizeof(culong))
      ),
      CK_ATTRIBUTE(attrType: CKA_TOKEN, pValue: addr f, ulValueLen: 1),
      CK_ATTRIBUTE(attrType: CKA_SENSITIVE, pValue: addr f, ulValueLen: 1),
      CK_ATTRIBUTE(attrType: CKA_EXTRACTABLE, pValue: addr t, ulValueLen: 1),
    ]
    var key: CK_OBJECT_HANDLE
    chk(
      fl.C_DeriveKey(
        CK_SESSION_HANDLE(h),
        addr mech,
        CK_OBJECT_HANDLE(base),
        addr tmpl[0],
        5,
        addr key,
      ),
      "C_DeriveKey",
    )
    try:
      result = getValue(h, uint(key), CKA_VALUE)
    finally:
      if fl.C_DestroyObject(CK_SESSION_HANDLE(h), key) != CKR_OK:
        destroyFailed = true
  result.signRaw = proc(h: uint, o: uint, digest: seq[byte]): seq[byte] {.gcsafe.} =
    var mech = CK_MECHANISM(mechanism: CKM_ECDSA, pParameter: nil, ulParameterLen: 0)
    chk(
      fl.C_SignInit(CK_SESSION_HANDLE(h), addr mech, CK_OBJECT_HANDLE(o)), "C_SignInit"
    )
    var sig = newSeq[byte](128)
    var n = CK_ULONG(sig.len)
    chk(
      fl.C_Sign(
        CK_SESSION_HANDLE(h),
        unsafeAddr digest[0],
        CK_ULONG(digest.len),
        addr sig[0],
        addr n,
      ),
      "C_Sign",
    )
    sig.setLen int(n)
    sig
