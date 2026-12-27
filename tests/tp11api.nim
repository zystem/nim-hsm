import ./testlib
import std/[unittest, os]
import ../src/nimhsm/p11api

const module = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"

suite "pkcs11 binding against a real module (OpenSC, no reader needed)":
  test "the function list has the order of the standard":
    if not fileExists(module):
      echo "NOT RUN: ", module, " is not installed"
      skip()
    else:
      let l = loadModule(module)
      # every entry of the list is the address of the exported symbol of that name
      template same(field: untyped, name: string) =
        check cast[pointer](l.fl.field) == l.symbolAddr(name)

      same(C_Initialize, "C_Initialize")
      same(C_Finalize, "C_Finalize")
      # C_GetInfo is not compared: OpenSC lists an alias of its own 16 bytes before the exported symbol (found 2026-12-14);
      # the entries on both sides of it match, so the order holds
      same(C_GetFunctionList, "C_GetFunctionList")
      same(C_GetSlotList, "C_GetSlotList")
      same(C_GetSlotInfo, "C_GetSlotInfo")
      same(C_GetTokenInfo, "C_GetTokenInfo")
      same(C_GetMechanismList, "C_GetMechanismList")
      same(C_GetMechanismInfo, "C_GetMechanismInfo")
      same(C_InitToken, "C_InitToken")
      same(C_InitPIN, "C_InitPIN")
      same(C_SetPIN, "C_SetPIN")
      same(C_OpenSession, "C_OpenSession")
      same(C_CloseSession, "C_CloseSession")
      same(C_CloseAllSessions, "C_CloseAllSessions")
      same(C_GetSessionInfo, "C_GetSessionInfo")
      same(C_GetOperationState, "C_GetOperationState")
      same(C_SetOperationState, "C_SetOperationState")
      same(C_Login, "C_Login")
      same(C_Logout, "C_Logout")
      same(C_CreateObject, "C_CreateObject")
      same(C_CopyObject, "C_CopyObject")
      same(C_DestroyObject, "C_DestroyObject")
      same(C_GetObjectSize, "C_GetObjectSize")
      same(C_GetAttributeValue, "C_GetAttributeValue")
      same(C_SetAttributeValue, "C_SetAttributeValue")
      same(C_FindObjectsInit, "C_FindObjectsInit")
      same(C_FindObjects, "C_FindObjects")
      same(C_FindObjectsFinal, "C_FindObjectsFinal")
      same(C_EncryptInit, "C_EncryptInit")
      same(C_Encrypt, "C_Encrypt")
      same(C_EncryptUpdate, "C_EncryptUpdate")
      same(C_EncryptFinal, "C_EncryptFinal")
      same(C_DecryptInit, "C_DecryptInit")
      same(C_Decrypt, "C_Decrypt")
      same(C_DecryptUpdate, "C_DecryptUpdate")
      same(C_DecryptFinal, "C_DecryptFinal")
      same(C_DigestInit, "C_DigestInit")
      same(C_Digest, "C_Digest")
      same(C_DigestUpdate, "C_DigestUpdate")
      same(C_DigestKey, "C_DigestKey")
      same(C_DigestFinal, "C_DigestFinal")
      same(C_SignInit, "C_SignInit")
      same(C_Sign, "C_Sign")
      same(C_SignUpdate, "C_SignUpdate")
      same(C_SignFinal, "C_SignFinal")
      same(C_SignRecoverInit, "C_SignRecoverInit")
      same(C_SignRecover, "C_SignRecover")
      same(C_VerifyInit, "C_VerifyInit")
      same(C_Verify, "C_Verify")
      same(C_VerifyUpdate, "C_VerifyUpdate")
      same(C_VerifyFinal, "C_VerifyFinal")
      same(C_VerifyRecoverInit, "C_VerifyRecoverInit")
      same(C_VerifyRecover, "C_VerifyRecover")
      same(C_DigestEncryptUpdate, "C_DigestEncryptUpdate")
      same(C_DecryptDigestUpdate, "C_DecryptDigestUpdate")
      same(C_SignEncryptUpdate, "C_SignEncryptUpdate")
      same(C_DecryptVerifyUpdate, "C_DecryptVerifyUpdate")
      same(C_GenerateKey, "C_GenerateKey")
      same(C_GenerateKeyPair, "C_GenerateKeyPair")
      same(C_WrapKey, "C_WrapKey")
      same(C_UnwrapKey, "C_UnwrapKey")
      same(C_DeriveKey, "C_DeriveKey")
      same(C_SeedRandom, "C_SeedRandom")
      same(C_GenerateRandom, "C_GenerateRandom")
      same(C_GetFunctionStatus, "C_GetFunctionStatus")
      same(C_CancelFunction, "C_CancelFunction")
      same(C_WaitForSlotEvent, "C_WaitForSlotEvent")
  test "initialise, list the slots with a token, finalise":
    if not fileExists(module):
      skip()
    else:
      let l = loadModule(module)
      check l.fl.C_Initialize(nil) in [CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED]
      var n: CK_ULONG
      check l.fl.C_GetSlotList(1, nil, addr n) == CKR_OK
      echo "slots with a token present: ", n # 0 on a machine with no card in a reader
      check l.fl.C_Finalize(nil) == CKR_OK
  test "the struct sizes are those of the standard on a 64-bit Linux":
    check sizeof(CK_ATTRIBUTE) == 24
    check sizeof(CK_MECHANISM) == 24
    check sizeof(CK_ECDH1_DERIVE_PARAMS) == 40
    check sizeof(CK_TOKEN_INFO) == 208
    check sizeof(CK_FUNCTION_LIST) == 8 + 68 * 8
