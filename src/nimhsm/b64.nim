## Standard base64 as Go's StdEncoding reads it: padding required, \r and \n ignored.
const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

proc b64encode*(b: openArray[byte]): string =
  result = newStringOfCap((b.len + 2) div 3 * 4)
  var i = 0
  while i + 2 < b.len:
    let n = (int(b[i]) shl 16) or (int(b[i + 1]) shl 8) or int(b[i + 2])
    result.add alpha[(n shr 18) and 63]
    result.add alpha[(n shr 12) and 63]
    result.add alpha[(n shr 6) and 63]
    result.add alpha[n and 63]
    i += 3
  if b.len - i == 1:
    let n = int(b[i]) shl 16
    result.add alpha[(n shr 18) and 63]
    result.add alpha[(n shr 12) and 63]
    result.add "=="
  elif b.len - i == 2:
    let n = (int(b[i]) shl 16) or (int(b[i + 1]) shl 8)
    result.add alpha[(n shr 18) and 63]
    result.add alpha[(n shr 12) and 63]
    result.add alpha[(n shr 6) and 63]
    result.add "="

proc b64decode*(s: string, outp: var seq[byte]): bool =
  outp = @[]
  var q: array[4, int]
  var qn = 0
  var pad = 0
  for ch in s:
    if ch == '\r' or ch == '\n':
      continue
    if pad > 0:
      if ch == '=' and qn + pad <= 4:
        (inc pad; continue )
      return false
    var v = -1
    if ch in 'A' .. 'Z':
      v = ord(ch) - ord('A')
    elif ch in 'a' .. 'z':
      v = ord(ch) - ord('a') + 26
    elif ch in '0' .. '9':
      v = ord(ch) - ord('0') + 52
    elif ch == '+':
      v = 62
    elif ch == '/':
      v = 63
    elif ch == '=':
      if qn < 2:
        return false
      pad = 1
      continue
    else:
      return false
    q[qn] = v
    inc qn
    if qn == 4:
      let n = (q[0] shl 18) or (q[1] shl 12) or (q[2] shl 6) or q[3]
      outp.add byte((n shr 16) and 255)
      outp.add byte((n shr 8) and 255)
      outp.add byte(n and 255)
      qn = 0
  if pad > 0:
    if qn + pad != 4:
      return false
    let n = (q[0] shl 18) or (q[1] shl 12) or (if qn > 2: q[2] shl 6 else: 0)
    outp.add byte((n shr 16) and 255)
    if qn == 3:
      outp.add byte((n shr 8) and 255)
    return true
  qn == 0
