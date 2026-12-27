## Small helpers: wiping, secret files, time, JSON text as hsmgate writes it.
import std/[os, posix, strutils, times]

var O_NOFOLLOW {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

proc explicitBzero(
  p: pointer, n: csize_t
) {.importc: "explicit_bzero", header: "<string.h>".}

proc burn*(p: pointer, n: int) =
  ## zero n bytes that the compiler may not drop as a dead store (a buffer that is freed or goes out of scope next)
  if n > 0:
    explicitBzero(p, csize_t(n))

proc wipe*(b: var seq[byte]) =
  if b.len > 0:
    burn(addr b[0], b.len)

proc wipe*(s: var string) =
  if s.len > 0:
    burn(addr s[0], s.len)

proc isValidUtf8*(s: string): bool =
  var i = 0
  while i < s.len:
    let c = ord(s[i])
    var n = 0
    var minv = 0
    if c < 0x80:
      inc i
      continue
    elif c >= 0xC2 and c <= 0xDF:
      n = 1
      minv = 0x80
    elif c >= 0xE0 and c <= 0xEF:
      n = 2
      minv = 0x800
    elif c >= 0xF0 and c <= 0xF4:
      n = 3
      minv = 0x10000
    else:
      return false
    if i + n >= s.len + 0 and i + n > s.high:
      return false
    var v = c and (0x3F shr n)
    for j in 1 .. n:
      let d = ord(s[i + j])
      if (d and 0xC0) != 0x80:
        return false
      v = (v shl 6) or (d and 0x3F)
    if v < minv or v > 0x10FFFF or (v >= 0xD800 and v <= 0xDFFF):
      return false
    i += n + 1
  true

proc goJsonString*(s: string): string =
  ## A JSON string as Go's encoding/json writes it (HTML-safe, invalid UTF-8 as U+FFFD).
  result = "\""
  const hexd = "0123456789abcdef"
  var i = 0
  while i < s.len:
    let ch = s[i]
    let c = ord(ch)
    if c < 0x80:
      case ch
      of '"':
        result.add "\\\""
      of '\\':
        result.add "\\\\"
      of '\n':
        result.add "\\n"
      of '\r':
        result.add "\\r"
      of '\t':
        result.add "\\t"
      of '<', '>', '&', '\x7f' .. '\x7f':
        if ch == '\x7f':
          result.add ch
        else:
          result.add "\\u00" & hexd[c shr 4] & hexd[c and 15]
      else:
        if c < 0x20:
          result.add "\\u00" & hexd[c shr 4] & hexd[c and 15]
        else:
          result.add ch
      inc i
    else:
      # one UTF-8 sequence, or U+FFFD for a bad byte
      var n = 0
      if c >= 0xC2 and c <= 0xDF:
        n = 1
      elif c >= 0xE0 and c <= 0xEF:
        n = 2
      elif c >= 0xF0 and c <= 0xF4:
        n = 3
      if n > 0 and i + n < s.len + 0 and isValidUtf8(s.substr(i, i + n)):
        let seq1 = s.substr(i, i + n)
        if seq1 == "\xE2\x80\xA8":
          result.add "\\u2028"
        elif seq1 == "\xE2\x80\xA9":
          result.add "\\u2029"
        else:
          result.add seq1
        i += n + 1
      else:
        result.add "\\ufffd"
        inc i
  result.add "\""

proc rfc3339Nano*(t: times.Time): string =
  let u = t.utc
  result = u.format("yyyy-MM-dd'T'HH:mm:ss")
  var frac = intToStr(u.nanosecond, 9).strip(leading = false, chars = {'0'})
  if frac.len > 0:
    result.add "." & frac
  result.add "Z"

proc readSecretFile*(path: string, maxBytes: int): string =
  ## Follows a link, opens once without following another, judges the open descriptor:
  ## a regular file, owned by the user of the service or root, no permission for group or others.
  let real = expandFilename(path)
  let fd = posix.open(real.cstring, O_RDONLY or O_NOFOLLOW or O_CLOEXEC or O_NONBLOCK)
  if fd < 0:
    raise newException(IOError, path & ": " & $strerror(errno))
  defer:
    discard posix.close(fd)
  var st: Stat
  if fstat(fd, st) != 0:
    raise newException(IOError, path & ": " & $strerror(errno))
  if not S_ISREG(st.st_mode):
    raise newException(IOError, path & " is not a regular file")
  if (int(st.st_mode) and 0o077) != 0:
    raise newException(
      IOError,
      path & " must not be readable by group or others (mode " &
        toOct(int(st.st_mode) and 0o777, 3) & ")",
    )
  if int(st.st_uid) != int(geteuid()) and int(st.st_uid) != 0:
    raise newException(IOError, path & " is owned by another user")
  if int(st.st_size) > maxBytes:
    raise newException(IOError, path & " is larger than " & $maxBytes & " bytes")
  result = newString(int(st.st_size))
  var got = 0
  while got < result.len:
    let n = posix.read(fd, addr result[got], result.len - got)
    if n <= 0:
      break
    got += n
  result.setLen got

import std/net

proc addrAllowed*(allowFrom: seq[string], remote: string): bool =
  ## whether the address of the TCP peer is in one of the addresses or CIDR blocks (never a header)
  var peerAddr: IpAddress
  try:
    peerAddr = parseIpAddress(remote)
  except ValueError:
    return false
  for a in allowFrom:
    var base = a
    var bits = -1
    let i = a.find('/')
    if i >= 0:
      base = a[0 ..< i]
      try:
        bits = parseInt(a[i + 1 .. ^1])
      except ValueError:
        continue
    var pa: IpAddress
    try:
      pa = parseIpAddress(base)
    except ValueError:
      continue
    if pa.family != peerAddr.family:
      continue
    let n = if pa.family == IpAddressFamily.IPv4: 4 else: 16
    if bits < 0:
      bits = n * 8
    var same = true
    for k in 0 ..< n:
      let have =
        if n == 4:
          peerAddr.address_v4[k]
        else:
          peerAddr.address_v6[k]
      let want =
        if n == 4:
          pa.address_v4[k]
        else:
          pa.address_v6[k]
      let take = max(0, min(8, bits - k * 8))
      let mask = byte((0xff shl (8 - take)) and 0xff)
      if (have and mask) != (want and mask):
        (same = false; break )
    if same:
      return true
  false

import std/[locks, tables]

type Failures* = ref object
  ## the refused credentials by the address of the peer: from an address with too many in a minute nothing is judged for the next minute
  lock: Lock
  by: Table[string, seq[int64]]

const
  failLimit = 20
  failWindow = 60

proc newFailures*(): Failures =
  result = Failures()
  initLock(result.lock)

proc recent(x: Failures, a: string, now: int64): seq[int64] =
  for t in x.by.getOrDefault(a):
    if now - t < failWindow:
      result.add t
  if result.len == 0:
    x.by.del a
  else:
    x.by[a] = result

proc blocked*(x: Failures, a: string, now: int64): bool =
  if x == nil or a == "":
    return false
  acquire(x.lock)
  defer:
    release(x.lock)
  x.recent(a, now).len >= failLimit

proc add*(x: Failures, a: string, now: int64) =
  if x == nil or a == "":
    return
  acquire(x.lock)
  defer:
    release(x.lock)
  if x.by.len > 10000:
    x.by = initTable[string, seq[int64]]()
    # a flood from many addresses must not grow the table without end
  var r = x.recent(a, now)
  r.add now
  x.by[a] = r
