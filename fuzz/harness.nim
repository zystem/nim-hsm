## The glue every fuzz target shares: libFuzzer calls `LLVMFuzzerTestOneInput`; the Nim runtime is started on the
## first call (the targets are built with --noMain). `fuzzEntry(input): body` gives `input` as a string.
proc NimMain() {.importc: "NimMain".}
var fuzzStarted* = false

template fuzzEntry*(input, body: untyped) =
  proc LLVMFuzzerTestOneInput(
      data: ptr UncheckedArray[byte], size: csize_t
  ): cint {.exportc, cdecl.} =
    if not fuzzStarted:
      fuzzStarted = true
      NimMain()
    var input = newString(int(size))
    if size > 0:
      copyMem(addr input[0], data, int(size))
    body
    return 0
