## A PKCS#11 module in software, for tests of the service end to end: one token with an EC P-256
## key pair (id 01) and a PIN. Built with `nim c --app:lib --mm:arc`. State is in the directory
## named by FAKEP11_STATE: `key.hex` (the private key), `pin`, `serial`; the token is "in the
## reader" while the file `present` exists; `tries` counts the wrong PINs (the third blocks it).
## It is a test tool: it keeps the key in a plain file and checks nothing a card would not.
import std/[strutils, posix]
import ../../src/nimhsm/[p11api, crypto, ecies]

var flist: CK_FUNCTION_LIST
var loggedIn = false
var secret: array[32, byte]
var haveSecret = false

# libc only: this module is loaded without the Nim runtime being started, so no `os` procs
proc c_getenv(name: cstring): cstring {.importc: "getenv", header: "<stdlib.h>".}
proc dir(): string =
  $c_getenv("FAKEP11_STATE")

proc present(): bool =
  access((dir() & "/present").cstring, F_OK) == 0

proc rd(name: string): string =
  let fd = posix.open((dir() & "/" & name).cstring, O_RDONLY)
  if fd < 0:
    return ""
  var buf = newString(4096)
  let n = posix.read(fd, addr buf[0], 4096)
  discard posix.close(fd)
  if n <= 0:
    return ""
  buf.setLen n
  buf.strip()

proc wr(name, text: string) =
  let fd =
    posix.open((dir() & "/" & name).cstring, O_WRONLY or O_CREAT or O_TRUNC, 0o600)
  if fd < 0:
    return
  if text.len > 0:
    discard posix.write(fd, unsafeAddr text[0], text.len)
  discard posix.close(fd)

proc privKey(): seq[byte] =
  var b: seq[byte]
  discard fromHex(rd("key.hex"), b)
  b

proc fInit(a: pointer): CK_RV {.cdecl.} =
  CKR_OK

proc fFinal(a: pointer): CK_RV {.cdecl.} =
  (loggedIn = false; CKR_OK)

proc fSlots(tp: uint8, slots: ptr CK_SLOT_ID, n: ptr CK_ULONG): CK_RV {.cdecl.} =
  let have = (if present(): 1 else: 0)
  if slots == nil:
    (n[] = CK_ULONG(have); return CKR_OK)
  if have == 1 and n[] >= 1:
    slots[] = 7
  n[] = CK_ULONG(have)
  CKR_OK

proc fill(dst: var openArray[char], s: string) =
  for i in 0 ..< dst.len:
    dst[i] = ' '
  for i in 0 ..< min(s.len, dst.len):
    dst[i] = s[i]

proc fTokenInfo(slot: CK_SLOT_ID, info: ptr CK_TOKEN_INFO): CK_RV {.cdecl.} =
  if not present():
    return CKR_TOKEN_NOT_PRESENT
  fill(info.label, "cinim (UserPIN)")
  fill(info.serialNumber, rd("serial"))
  CKR_OK

proc fOpen(
    slot: CK_SLOT_ID, flags: CK_FLAGS, app, notify: pointer, h: ptr CK_SESSION_HANDLE
): CK_RV {.cdecl.} =
  if not present():
    return CKR_TOKEN_NOT_PRESENT
  h[] = 1
  loggedIn = false
  CKR_OK

proc fClose(h: CK_SESSION_HANDLE): CK_RV {.cdecl.} =
  CKR_OK

proc fLogin(
    h: CK_SESSION_HANDLE, ut: culong, pin: pointer, n: CK_ULONG
): CK_RV {.cdecl.} =
  if not present():
    return CKR_DEVICE_REMOVED
  if loggedIn:
    return CKR_USER_ALREADY_LOGGED_IN
  var tries = (
    try:
      parseInt(rd("tries"))
    except CatchableError:
      0
  )
  if tries >= 3:
    return CKR_PIN_LOCKED
  var given = newString(int(n))
  if n > 0:
    copyMem(addr given[0], pin, int(n))
  if given != rd("pin"):
    wr("tries", $(tries + 1))
    return CKR_PIN_INCORRECT
  wr("tries", "0")
  loggedIn = true
  CKR_OK

proc fLogout(h: CK_SESSION_HANDLE): CK_RV {.cdecl.} =
  (loggedIn = false; CKR_OK)

var findId: seq[byte]
var findClass: culong
var findDone = true
proc fFindInit(
    h: CK_SESSION_HANDLE, tmpl: ptr CK_ATTRIBUTE, n: CK_ULONG
): CK_RV {.cdecl.} =
  if not present():
    return CKR_DEVICE_REMOVED
  let a = cast[ptr UncheckedArray[CK_ATTRIBUTE]](tmpl)
  findId = @[]
  findClass = 0
  for i in 0 ..< int(n):
    if a[i].attrType == CKA_CLASS:
      findClass = cast[ptr culong](a[i].pValue)[]
    elif a[i].attrType == CKA_ID:
      for j in 0 ..< int(a[i].ulValueLen):
        findId.add cast[ptr UncheckedArray[byte]](a[i].pValue)[j]
  findDone = false
  CKR_OK

proc fFind(
    h: CK_SESSION_HANDLE, objs: ptr CK_OBJECT_HANDLE, mx: CK_ULONG, count: ptr CK_ULONG
): CK_RV {.cdecl.} =
  count[] = 0
  if not findDone and findId == @[1'u8] and mx >= 1:
    objs[] = CK_OBJECT_HANDLE(findClass) # the handle says the class: 2 public, 3 private
    count[] = 1
  findDone = true
  CKR_OK

proc fFindFinal(h: CK_SESSION_HANDLE): CK_RV {.cdecl.} =
  CKR_OK

proc fGetAttr(
    h: CK_SESSION_HANDLE, o: CK_OBJECT_HANDLE, tmpl: ptr CK_ATTRIBUTE, n: CK_ULONG
): CK_RV {.cdecl.} =
  if not present():
    return CKR_DEVICE_REMOVED
  var data: seq[byte]
  case tmpl.attrType
  of CKA_EC_POINT:
    data = @[0x04'u8, 0x41] & p256Public(privKey())
  of CKA_VALUE:
    if not haveSecret:
      return 0x82.CK_RV # CKR_OBJECT_HANDLE_INVALID
    data = @secret
  else:
    return 0x12.CK_RV # CKR_ATTRIBUTE_TYPE_INVALID
  if tmpl.pValue == nil:
    (tmpl.ulValueLen = CK_ULONG(data.len); return CKR_OK)
  if int(tmpl.ulValueLen) < data.len:
    return 0x150.CK_RV
  copyMem(tmpl.pValue, addr data[0], data.len)
  tmpl.ulValueLen = CK_ULONG(data.len)
  CKR_OK

proc fDerive(
    h: CK_SESSION_HANDLE,
    m: ptr CK_MECHANISM,
    base: CK_OBJECT_HANDLE,
    tmpl: ptr CK_ATTRIBUTE,
    n: CK_ULONG,
    key: ptr CK_OBJECT_HANDLE,
): CK_RV {.cdecl.} =
  if not present():
    return CKR_DEVICE_REMOVED
  if not loggedIn:
    return CKR_USER_NOT_LOGGED_IN
  if m.mechanism != CKM_ECDH1_DERIVE:
    return 0x70.CK_RV
  let p = cast[ptr CK_ECDH1_DERIVE_PARAMS](m.pParameter)
  if p.kdf != CKD_NULL:
    return 0x70.CK_RV
  var peer = newSeq[byte](int(p.ulPublicDataLen))
  copyMem(addr peer[0], p.pPublicData, peer.len)
  let (ok, z) = p256Mul(peer, privKey())
  if not ok:
    return 0x13.CK_RV
  secret = z
  haveSecret = true
  key[] = 99
  CKR_OK

proc fDestroy(h: CK_SESSION_HANDLE, o: CK_OBJECT_HANDLE): CK_RV {.cdecl.} =
  (haveSecret = false; secret = default(array[32, byte]); CKR_OK)

proc fSignInit(
    h: CK_SESSION_HANDLE, m: ptr CK_MECHANISM, key: CK_OBJECT_HANDLE
): CK_RV {.cdecl.} =
  if not loggedIn:
    return CKR_USER_NOT_LOGGED_IN
  if m.mechanism != CKM_ECDSA:
    return 0x70.CK_RV
  CKR_OK

proc fSign(
    h: CK_SESSION_HANDLE, data: pointer, dl: CK_ULONG, sig: pointer, sl: ptr CK_ULONG
): CK_RV {.cdecl.} =
  var d = newSeq[byte](int(dl))
  copyMem(addr d[0], data, d.len)
  let der = ecdsaSignDer(privKey(), d)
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
  if int(sl[]) < 64:
    return 0x150.CK_RV
  copyMem(sig, addr raw[0], 64)
  sl[] = 64
  CKR_OK

proc C_GetFunctionList(p: ptr ptr CK_FUNCTION_LIST): CK_RV {.cdecl, exportc, dynlib.} =
  flist = CK_FUNCTION_LIST(version: CK_VERSION(major: 2, minor: 40))
  template put(field, fn: untyped) =
    field = cast[typeof(field)](fn)

  put(flist.C_Initialize, fInit)
  put(flist.C_Finalize, fFinal)
  put(flist.C_GetSlotList, fSlots)
  put(flist.C_GetTokenInfo, fTokenInfo)
  put(flist.C_OpenSession, fOpen)
  put(flist.C_CloseSession, fClose)
  put(flist.C_Login, fLogin)
  put(flist.C_Logout, fLogout)
  put(flist.C_FindObjectsInit, fFindInit)
  put(flist.C_FindObjects, fFind)
  put(flist.C_FindObjectsFinal, fFindFinal)
  put(flist.C_GetAttributeValue, fGetAttr)
  put(flist.C_DeriveKey, fDerive)
  put(flist.C_DestroyObject, fDestroy)
  put(flist.C_SignInit, fSignInit)
  put(flist.C_Sign, fSign)
  p[] = addr flist
  CKR_OK
