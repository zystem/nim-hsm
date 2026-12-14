import ./testlib
import std/[unittest, os, posix, strutils, json, times, monotimes]
import ../src/nimhsm/audit

let dir = getTempDir() / "nimhsm-taudit"
removeDir dir
createDir dir

proc ev(i: int): Event = Event(requestId: "r" & $i, client: "c", face: "transit", op: "encrypt", result: "ok")

proc lines(path: string): seq[string] =
  for l in readFile(path).splitLines:
    if l != "": result.add l

proc modeOf(path: string): int =
  var st: Stat
  discard stat(path.cstring, st)
  int(st.st_mode) and 0o777

suite "the audit file":
  test "a file that is made has mode 0640 whatever the umask, and one that exists keeps its mode":
    let old = umask(0o077)
    defer: discard umask(old)
    let p = dir / "mode.log"
    let l = newAuditLog(p, false, false)
    check l.write(ev(1))
    check modeOf(p) == 0o640
    let q = dir / "keep.log"
    writeFile(q, "")
    discard chmod(q.cstring, Mode(0o600))
    let l2 = newAuditLog(q, false, false)
    check l2.write(ev(1))
    check modeOf(q) == 0o600
  test "rotation: the file becomes .1, .1 becomes .2, the oldest beyond max_files is dropped, no line is split":
    let p = dir / "rot.log"
    let one = encode(ev(100), getTime()).len
    let l = newAuditLog(p, false, false, maxBytes = int64(one * 3 + 10), keep = 2)
    for i in 100 .. 120: check l.write(ev(i))
    check fileExists(p) and fileExists(p & ".1") and fileExists(p & ".2")
    check not fileExists(p & ".3")
    var n = 0
    for f in [p, p & ".1", p & ".2"]:
      check readFile(f).len <= one * 3 + 10 + 16
      for line in lines(f):
        discard parseJson(line)        # every line is whole
        inc n
    check n <= 21 and n >= 7            # the oldest were dropped, the newest kept
    check parseJson(lines(p)[^1])["request_id"].getStr == "r120"
  test "an unfinished last line is ended before the next one is written":
    let p = dir / "cut.log"
    writeFile(p, "{\"time\":\"x\",\"cli")             # a write cut short by a power loss
    let l = newAuditLog(p, false, false)
    check l.write(ev(5))
    let ls = lines(p)
    check ls.len == 2
    check ls[0] == "{\"time\":\"x\",\"cli"
    check parseJson(ls[1])["request_id"].getStr == "r5"
  test "reopen after a rename by logrotate":
    let p = dir / "re.log"
    let l = newAuditLog(p, false, false)
    check l.write(ev(1))
    moveFile(p, p & ".old")
    check l.write(ev(2))                                  # still the old file
    check lines(p & ".old").len == 2
    l.reopen()
    check l.write(ev(3))
    check lines(p).len == 1 and parseJson(lines(p)[0])["request_id"].getStr == "r3"
  test "with sync the directory is synced after a file is created or renamed, and while that fails no line is written":
    let p = dir / "sync.log"
    var fails = true
    let lf = newLogFile(p, int64(0), 5, false)
    lf.sync = true
    lf.dirDirty = true
    lf.syncDirHook = proc (d: string): bool {.gcsafe.} = not fails
    check lf.writeLine("one\n", nil) != ""                # the directory cannot be synced: nothing is written
    check readFile(p) == ""
    fails = false
    check lf.writeLine("one\n", nil) == ""
    check readFile(p) == "one\n"
  test "a write that fails is an error of the call":
    let p = dir / "fail.log"
    let lf = newLogFile(p, int64(0), 5, false)
    lf.writeHook = proc (fd: cint, s: string): int {.gcsafe.} = -1     # a full disk
    check lf.writeLine("x\n", nil) != ""

suite "the time limit of a write":
  test "a sink that does not answer refuses the call after the limit, the next ones at once, and it recovers":
    var gate = create(int)
    gate[] = 0
    let sink = proc (line: string): string {.gcsafe.} =
      {.cast(gcsafe).}:
        while gate[] == 0: sleep(5)               # a pipe that nobody reads
      ""
    let l = newAuditLogSink(sink, 300)
    var late = 0
    l.late = proc (e: Event, tookMs: int, err: string) {.gcsafe.} = {.cast(gcsafe).}: inc late
    let t0 = getMonoTime()
    check not l.write(ev(1))
    let took = (getMonoTime() - t0).inMilliseconds
    check took >= 250 and took < 1500
    check not l.healthy
    let t1 = getMonoTime()
    check not l.write(ev(2))                      # the line is still stuck: at once
    check (getMonoTime() - t1).inMilliseconds < 100
    gate[] = 1                                    # the reader goes on
    sleep(200)
    check late == 1
    check l.write(ev(3))                          # the log answers again
    check l.healthy
  test "a slow sink that answers within the limit is fine":
    let sink = proc (line: string): string {.gcsafe.} = (sleep(50); "")
    let l = newAuditLogSink(sink, 1000)
    for i in 0 ..< 5: check l.write(ev(i))
  test "a sink that fails refuses the call and the log is unhealthy until a write succeeds":
    var bad = true
    let sink = proc (line: string): string {.gcsafe.} = {.cast(gcsafe).}: (if bad: "disk full" else: "")
    let l = newAuditLogSink(sink, 1000)
    check not l.write(ev(1))
    check not l.healthy
    bad = false
    check l.write(ev(2))
    check l.healthy
