## The finite line to the tokens: at most `concurrent` run and as many wait; the next is refused
## at once, and one that waits longer than the queue time gives up.
import std/[locks, monotimes, times, os]

type Gate* = ref object
  lock: Lock
  concurrent, running, admitted: int
  queueMs: int

proc newGate*(concurrent: int, queueMs: int): Gate =
  result = Gate(concurrent: concurrent, queueMs: queueMs)
  initLock(result.lock)

proc take*(g: Gate): bool =
  ## true: the caller has a turn and must call release.
  if g == nil:
    return true
  acquire(g.lock)
  if g.admitted >= 2 * g.concurrent:
    release(g.lock)
    return false
  inc g.admitted
  release(g.lock)
  let deadline = getMonoTime() + initDuration(milliseconds = g.queueMs)
  while true:
    acquire(g.lock)
    if g.running < g.concurrent:
      inc g.running
      release(g.lock)
      return true
    release(g.lock)
    if getMonoTime() >= deadline:
      break
    sleep(1)
  acquire(g.lock)
  dec g.admitted
  release(g.lock)
  false

proc release*(g: Gate) =
  if g == nil:
    return
  acquire(g.lock)
  dec g.running
  dec g.admitted
  release(g.lock)

proc running*(g: Gate): int =
  acquire(g.lock)
  result = g.running
  release(g.lock)

proc inLine*(g: Gate): int =
  acquire(g.lock)
  result = g.admitted
  release(g.lock)
