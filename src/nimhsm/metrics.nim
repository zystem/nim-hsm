## Counters in the text format of Prometheus (internal/metrics of hsmgate): what the service decides, by face and outcome class
## (basic) or by face, operation and result word (full). No label that a peer can choose. Served on the admin socket only.
import std/[locks, tables, strutils, algorithm]
import ./audit

type
  Key = tuple[face, op, res: string]
  Registry* = ref object
    lock: Lock
    full: bool
    requests: Table[Key, uint64]
    auditFail: uint64

  Gauge* = object
    counter*: bool
    name*, help*, labels*: string
    value*: float64

proc newRegistry*(full: bool): Registry =
  result = Registry(full: full)
  initLock(result.lock)

proc outcome*(word: string): string =
  case word
  of "ok", "attempt":
    "ok"
  of "forbidden", "forbidden_context", "unauthenticated", "unknown_access_key",
      "bad_signature", "unsigned", "malformed_signature", "credential_mismatch",
      "address_refused", "bad_usage", "bad_algorithm", "not_lockable", "bad_audience",
      "bad_subject", "credential_changed":
    "denied"
  of "throttled", "busy", "throttled_auth":
    "throttled"
  of "locked", "unavailable", "internal_error":
    "error"
  of "":
    "other"
  else:
    "invalid"

proc clean(s: string): string =
  if s.len > 40 or s.contains({'"', '\\', '\n'}): "other" else: s

proc observe*(r: Registry, e: Event, failed: bool) =
  acquire(r.lock)
  defer:
    release(r.lock)
  let k: Key =
    if r.full:
      (clean(e.face), clean(e.op), clean(e.result))
    else:
      (clean(e.face), "", outcome(e.result))
  if r.requests.len < 2000 or k in r.requests: # a bound, whatever the results are
    r.requests[k] = r.requests.getOrDefault(k) + 1
  if failed:
    inc r.auditFail

proc quoted(s: string): string =
  "\"" & s.replace("\\", "\\\\").replace("\"", "\\\"") & "\""

proc fmtG*(v: float64): string =
  ## Go's %g: the shortest digits, and an exponent from 1e+21? no: from exp >= 21 for %v, but 6 for %g
  if v == 0:
    return "0"
  var digits = ""
  var exp10 = 0
  if v == float64(int64(v)) and v > 0:
    let s = $int64(v)
    exp10 = s.len - 1
    digits = s.strip(chars = {'0'}, leading = false)
  else:
    return $v
  if exp10 < -4 or exp10 >= 6:
    result = digits[0 .. 0]
    if digits.len > 1:
      result.add "." & digits[1 .. ^1]
    result.add "e+" & (if exp10 < 10: "0" else: "") & $exp10
  else:
    result = $int64(v)

proc render*(r: Registry, gauges: seq[Gauge]): string =
  acquire(r.lock)
  var keys: seq[Key]
  for k in r.requests.keys:
    keys.add k
  keys.sort(
    proc(a, b: Key): int =
      if a.face != b.face:
        return cmp(a.face, b.face)
      if a.op != b.op:
        return cmp(a.op, b.op)
      cmp(a.res, b.res)
  )
  var counts: seq[uint64]
  for k in keys:
    counts.add r.requests[k]
  let fail = r.auditFail
  release(r.lock)
  result =
    "# HELP hsmgate_requests_total Decisions of the service, by face and outcome class (basic) or by face, operation and result (full).\n"
  result.add "# TYPE hsmgate_requests_total counter\n"
  for i, k in keys:
    if r.full:
      result.add "hsmgate_requests_total{face=" & quoted(k.face) & ",op=" & quoted(k.op) &
        ",result=" & quoted(k.res) & "} " & $counts[i] & "\n"
    else:
      result.add "hsmgate_requests_total{face=" & quoted(k.face) & ",outcome=" &
        quoted(k.res) & "} " & $counts[i] & "\n"
  result.add "# HELP hsmgate_audit_write_failures_total Audit lines that could not be written.\n"
  result.add "# TYPE hsmgate_audit_write_failures_total counter\n"
  result.add "hsmgate_audit_write_failures_total " & $fail & "\n"
  var seen: seq[string]
  for g in gauges:
    if g.name notin seen:
      seen.add g.name
      result.add "# HELP " & g.name & " " & g.help & "\n# TYPE " & g.name & " " &
        (if g.counter: "counter" else: "gauge") & "\n"
    if g.labels != "":
      result.add g.name & "{" & g.labels & "} " & fmtG(g.value) & "\n"
    else:
      result.add g.name & " " & fmtG(g.value) & "\n"
