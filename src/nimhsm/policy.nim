## Deny by default, per client and key, with operations and rate limits (internal/policy).
import std/[locks, tables, times, strutils]
import ./config

type
  Decision* = enum
    dAllow
    dForbidden
    dThrottled

  Window = object
    minute, day: int64
    minuteN, dayN: int

  Counters* = ref object
    lock: Lock
    win: Table[string, Window]

  Policy* = ref object
    cfg*: Config
    c*: Counters
    nowFn*: proc(): int64 {.gcsafe.}

const MetaPerMinute* = 120

proc newCounters*(): Counters =
  result = Counters()
  initLock(result.lock)

proc newPolicy*(cfg: Config, c: Counters = nil): Policy =
  Policy(
    cfg: cfg,
    c: (if c == nil: newCounters() else: c),
    nowFn: proc(): int64 {.gcsafe.} =
      getTime().toUnix,
  )

proc grantOf(p: Policy, client, key: string): (bool, Grant) =
  for cl in p.cfg.clients:
    if cl.name == client:
      for (k, g) in cl.keys:
        if k == key:
          return (true, g)
  (false, Grant())

proc allowed*(p: Policy, client, key: string): bool =
  p.grantOf(client, key)[0]

proc spend(p: Policy, id: string, perMinute, perDay: int): Decision =
  let now = p.nowFn()
  acquire(p.c.lock)
  defer:
    release(p.c.lock)
  var w = p.c.win.getOrDefault(id)
  let m = now div 60
  if m != w.minute:
    (w.minute = m; w.minuteN = 0)
  let d = now div 86400
  if d != w.day:
    (w.day = d; w.dayN = 0)
  if (perMinute > 0 and w.minuteN >= perMinute) or (perDay > 0 and w.dayN >= perDay):
    p.c.win[id] = w
    return dThrottled
  inc w.minuteN
  inc w.dayN
  p.c.win[id] = w
  dAllow

proc check*(p: Policy, client, key, op: string): Decision =
  let (ok, g) = p.grantOf(client, key)
  if not ok or op notin g.ops:
    return dForbidden
  p.spend(client & "\0" & key, g.perMinute, g.perDay)

proc checkMeta*(p: Policy, client, key: string): Decision =
  if not p.allowed(client, key):
    return dForbidden
  p.spend(client & "\0" & key & "\0meta", MetaPerMinute, 0)

proc checkList*(p: Policy, client: string): Decision =
  p.spend(client & "\0list", MetaPerMinute, 0)

proc contextAllowed*(k: Key, ctx: string): bool =
  for a in k.aad.allow:
    if ctx.startsWith(a):
      return true

proc contextOk*(p: Policy, client, key, ctx: string): bool =
  let (ok, g) = p.grantOf(client, key)
  if not ok:
    return false
  if g.contexts.len == 0:
    return true
  for x in g.contexts:
    if ctx.startsWith(x):
      return true
