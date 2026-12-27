## PKCS#11 (Cryptoki 2.40) through dlopen: the few calls the service needs, nothing else. The layout
## of CK_FUNCTION_LIST is checked in tests/tp11api.nim against the symbols of a real module.
import std/[dynlib, strutils]

type
  CK_ULONG* = culong
  CK_RV* = culong
  CK_FLAGS* = culong
  CK_SLOT_ID* = culong
  CK_SESSION_HANDLE* = culong
  CK_OBJECT_HANDLE* = culong
  CK_ATTRIBUTE_TYPE* = culong
  CK_MECHANISM_TYPE* = culong

  CK_ATTRIBUTE* = object
    attrType*: CK_ATTRIBUTE_TYPE
    pValue*: pointer
    ulValueLen*: CK_ULONG

  CK_MECHANISM* = object
    mechanism*: CK_MECHANISM_TYPE
    pParameter*: pointer
    ulParameterLen*: CK_ULONG

  CK_ECDH1_DERIVE_PARAMS* = object
    kdf*: culong
    ulSharedDataLen*: CK_ULONG
    pSharedData*: pointer
    ulPublicDataLen*: CK_ULONG
    pPublicData*: pointer

  CK_VERSION* = object
    major*, minor*: uint8

  CK_TOKEN_INFO* = object
    label*: array[32, char]
    manufacturerID*: array[32, char]
    model*: array[16, char]
    serialNumber*: array[16, char]
    flags*: CK_FLAGS
    ulMaxSessionCount*, ulSessionCount*, ulMaxRwSessionCount*, ulRwSessionCount*:
      CK_ULONG
    ulMaxPinLen*, ulMinPinLen*: CK_ULONG
    ulTotalPublicMemory*, ulFreePublicMemory*, ulTotalPrivateMemory*,
      ulFreePrivateMemory*: CK_ULONG
    hardwareVersion*, firmwareVersion*: CK_VERSION
    utcTime*: array[16, char]

  Fn = pointer
  CK_FUNCTION_LIST* = object
    version*: CK_VERSION
    ## the entries in the order of the standard; only some have their types here
    C_Initialize*: proc(a: pointer): CK_RV {.cdecl, gcsafe.}
    C_Finalize*: proc(a: pointer): CK_RV {.cdecl, gcsafe.}
    C_GetInfo*: Fn
    C_GetFunctionList*: Fn
    C_GetSlotList*: proc(
      tokenPresent: uint8, slots: ptr CK_SLOT_ID, count: ptr CK_ULONG
    ): CK_RV {.cdecl, gcsafe.}
    C_GetSlotInfo*: Fn
    C_GetTokenInfo*:
      proc(slot: CK_SLOT_ID, info: ptr CK_TOKEN_INFO): CK_RV {.cdecl, gcsafe.}
    C_GetMechanismList*, C_GetMechanismInfo*, C_InitToken*, C_InitPIN*, C_SetPIN*: Fn
    C_OpenSession*: proc(
      slot: CK_SLOT_ID, flags: CK_FLAGS, app, notify: pointer, h: ptr CK_SESSION_HANDLE
    ): CK_RV {.cdecl, gcsafe.}
    C_CloseSession*: proc(h: CK_SESSION_HANDLE): CK_RV {.cdecl, gcsafe.}
    C_CloseAllSessions*, C_GetSessionInfo*, C_GetOperationState*, C_SetOperationState*:
      Fn
    C_Login*: proc(
      h: CK_SESSION_HANDLE, userType: culong, pin: pointer, pinLen: CK_ULONG
    ): CK_RV {.cdecl, gcsafe.}
    C_Logout*: proc(h: CK_SESSION_HANDLE): CK_RV {.cdecl, gcsafe.}
    C_CreateObject*, C_CopyObject*: Fn
    C_DestroyObject*:
      proc(h: CK_SESSION_HANDLE, o: CK_OBJECT_HANDLE): CK_RV {.cdecl, gcsafe.}
    C_GetObjectSize*: Fn
    C_GetAttributeValue*: proc(
      h: CK_SESSION_HANDLE, o: CK_OBJECT_HANDLE, tmpl: ptr CK_ATTRIBUTE, n: CK_ULONG
    ): CK_RV {.cdecl, gcsafe.}
    C_SetAttributeValue*: Fn
    C_FindObjectsInit*: proc(
      h: CK_SESSION_HANDLE, tmpl: ptr CK_ATTRIBUTE, n: CK_ULONG
    ): CK_RV {.cdecl, gcsafe.}
    C_FindObjects*: proc(
      h: CK_SESSION_HANDLE,
      objs: ptr CK_OBJECT_HANDLE,
      max: CK_ULONG,
      count: ptr CK_ULONG,
    ): CK_RV {.cdecl, gcsafe.}
    C_FindObjectsFinal*: proc(h: CK_SESSION_HANDLE): CK_RV {.cdecl, gcsafe.}
    C_EncryptInit*, C_Encrypt*, C_EncryptUpdate*, C_EncryptFinal*, C_DecryptInit*,
      C_Decrypt*, C_DecryptUpdate*, C_DecryptFinal*: Fn
    C_DigestInit*, C_Digest*, C_DigestUpdate*, C_DigestKey*, C_DigestFinal*: Fn
    C_SignInit*: proc(
      h: CK_SESSION_HANDLE, m: ptr CK_MECHANISM, key: CK_OBJECT_HANDLE
    ): CK_RV {.cdecl, gcsafe.}
    C_Sign*: proc(
      h: CK_SESSION_HANDLE,
      data: pointer,
      dataLen: CK_ULONG,
      sig: pointer,
      sigLen: ptr CK_ULONG,
    ): CK_RV {.cdecl, gcsafe.}
    C_SignUpdate*, C_SignFinal*, C_SignRecoverInit*, C_SignRecover*: Fn
    C_VerifyInit*, C_Verify*, C_VerifyUpdate*, C_VerifyFinal*, C_VerifyRecoverInit*,
      C_VerifyRecover*: Fn
    C_DigestEncryptUpdate*, C_DecryptDigestUpdate*, C_SignEncryptUpdate*,
      C_DecryptVerifyUpdate*: Fn
    C_GenerateKey*, C_GenerateKeyPair*, C_WrapKey*, C_UnwrapKey*: Fn
    C_DeriveKey*: proc(
      h: CK_SESSION_HANDLE,
      m: ptr CK_MECHANISM,
      base: CK_OBJECT_HANDLE,
      tmpl: ptr CK_ATTRIBUTE,
      n: CK_ULONG,
      key: ptr CK_OBJECT_HANDLE,
    ): CK_RV {.cdecl, gcsafe.}
    C_SeedRandom*, C_GenerateRandom*, C_GetFunctionStatus*, C_CancelFunction*,
      C_WaitForSlotEvent*: Fn

const
  CKR_OK* = 0.CK_RV
  CKR_GENERAL_ERROR* = 0x05.CK_RV
  CKR_DEVICE_ERROR* = 0x30.CK_RV
  CKR_DEVICE_MEMORY* = 0x31.CK_RV
  CKR_DEVICE_REMOVED* = 0x32.CK_RV
  CKR_PIN_INCORRECT* = 0xA0.CK_RV
  CKR_PIN_LEN_RANGE* = 0xA2.CK_RV
  CKR_PIN_LOCKED* = 0xA4.CK_RV
  CKR_SESSION_CLOSED* = 0xB0.CK_RV
  CKR_SESSION_HANDLE_INVALID* = 0xB3.CK_RV
  CKR_TOKEN_NOT_PRESENT* = 0xE0.CK_RV
  CKR_TOKEN_NOT_RECOGNIZED* = 0xE1.CK_RV
  CKR_USER_ALREADY_LOGGED_IN* = 0x100.CK_RV
  CKR_USER_NOT_LOGGED_IN* = 0x101.CK_RV
  CKR_CRYPTOKI_NOT_INITIALIZED* = 0x190.CK_RV
  CKR_CRYPTOKI_ALREADY_INITIALIZED* = 0x191.CK_RV
  CKF_SERIAL_SESSION* = 0x4.CK_FLAGS
  CKU_USER* = 1.culong
  CKO_PUBLIC_KEY* = 2.culong
  CKO_PRIVATE_KEY* = 3.culong
  CKO_SECRET_KEY* = 4.culong
  CKA_CLASS* = 0x0.CK_ATTRIBUTE_TYPE
  CKA_TOKEN* = 0x1.CK_ATTRIBUTE_TYPE
  CKA_VALUE* = 0x11.CK_ATTRIBUTE_TYPE
  CKA_KEY_TYPE* = 0x100.CK_ATTRIBUTE_TYPE
  CKA_ID* = 0x102.CK_ATTRIBUTE_TYPE
  CKA_SENSITIVE* = 0x103.CK_ATTRIBUTE_TYPE
  CKA_EXTRACTABLE* = 0x162.CK_ATTRIBUTE_TYPE
  CKA_EC_POINT* = 0x181.CK_ATTRIBUTE_TYPE
  CKK_GENERIC_SECRET* = 0x10.culong
  CKM_ECDSA* = 0x1041.CK_MECHANISM_TYPE
  CKM_ECDH1_DERIVE* = 0x1050.CK_MECHANISM_TYPE
  CKD_NULL* = 1.culong

type
  P11Error* = object of CatchableError
    rv*: CK_RV

  P11Lib* = ref object
    handle: LibHandle
    fl*: ptr CK_FUNCTION_LIST
    path*: string

proc rvName(rv: CK_RV): string =
  case rv
  of CKR_GENERAL_ERROR: "CKR_GENERAL_ERROR"
  of CKR_DEVICE_ERROR: "CKR_DEVICE_ERROR"
  of CKR_DEVICE_MEMORY: "CKR_DEVICE_MEMORY"
  of CKR_DEVICE_REMOVED: "CKR_DEVICE_REMOVED"
  of CKR_PIN_INCORRECT: "CKR_PIN_INCORRECT"
  of CKR_PIN_LEN_RANGE: "CKR_PIN_LEN_RANGE"
  of CKR_PIN_LOCKED: "CKR_PIN_LOCKED"
  of CKR_SESSION_CLOSED: "CKR_SESSION_CLOSED"
  of CKR_SESSION_HANDLE_INVALID: "CKR_SESSION_HANDLE_INVALID"
  of CKR_TOKEN_NOT_PRESENT: "CKR_TOKEN_NOT_PRESENT"
  of CKR_TOKEN_NOT_RECOGNIZED: "CKR_TOKEN_NOT_RECOGNIZED"
  of CKR_USER_ALREADY_LOGGED_IN: "CKR_USER_ALREADY_LOGGED_IN"
  of CKR_USER_NOT_LOGGED_IN: "CKR_USER_NOT_LOGGED_IN"
  of CKR_CRYPTOKI_NOT_INITIALIZED: "CKR_CRYPTOKI_NOT_INITIALIZED"
  of CKR_CRYPTOKI_ALREADY_INITIALIZED: "CKR_CRYPTOKI_ALREADY_INITIALIZED"
  of 0x13: "CKR_ARGUMENTS_BAD"
  of 0x12: "CKR_ATTRIBUTE_TYPE_INVALID"
  of 0x70: "CKR_MECHANISM_INVALID"
  of 0x82: "CKR_OBJECT_HANDLE_INVALID"
  of 0x150: "CKR_BUFFER_TOO_SMALL"
  else: "CKR_UNKNOWN"

proc raiseRv*(rv: CK_RV, what: string) {.noreturn.} =
  ## the words of hsmgate's library: "pkcs11: 0xA0: CKR_PIN_INCORRECT" (the call that failed is not in them)
  var e = newException(
    P11Error,
    "pkcs11: 0x" &
      (BiggestInt(rv)).toHex(4).strip(chars = {'0'}, trailing = false).toUpperAscii &
      ": " & rvName(rv),
  )
  e.rv = rv
  raise e

proc loadModule*(path: string): P11Lib =
  let h = loadLib(path)
  if h == nil:
    raise newException(P11Error, "cannot load " & path)
  let gfl = cast[proc(p: ptr ptr CK_FUNCTION_LIST): CK_RV {.cdecl, gcsafe.}](symAddr(
    h, "C_GetFunctionList"
  ))
  if gfl == nil:
    raise newException(P11Error, path & " has no C_GetFunctionList")
  var fl: ptr CK_FUNCTION_LIST
  let rv = gfl(addr fl)
  if rv != CKR_OK or fl == nil:
    raiseRv(rv, "C_GetFunctionList")
  P11Lib(handle: h, fl: fl, path: path)

proc symbolAddr*(l: P11Lib, name: string): pointer =
  symAddr(l.handle, name)

proc padded(a: openArray[char]): string =
  for c in a:
    result.add c
  while result.len > 0 and result[^1] == ' ':
    result.setLen result.len - 1
  while result.len > 0 and result[^1] == '\0':
    result.setLen result.len - 1

proc labelOf*(i: CK_TOKEN_INFO): string =
  padded(i.label).strip(chars = {' ', '\0'})

proc serialOf*(i: CK_TOKEN_INFO): string =
  padded(i.serialNumber).strip(chars = {' ', '\0'})
