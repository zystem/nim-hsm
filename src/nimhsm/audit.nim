## One JSON line per decision (docs/audit-log.md of hsmgate), written before the answer: a failed write means the call is
## refused with 503. Port of internal/audit: the file (mode 0640, rotation by size, fsync with the directory, the end of a cut
## line repaired, reopened on SIGHUP) and the time limit of a write: a reader of standard output that stopped reading, or a
## disk that does not answer, makes the calls fail instead of hanging.
import std/[locks, posix, times, os, monotimes]
import ./util

type
  Event* = object
    requestId*, client*, face*, key*, op*, context*, tlsGroup*, result*: string

  ## where the lines go: returns "" or the reason it failed
  Sink* = proc(line: string): string {.gcsafe.}

  LogFile* = ref object
    lock: Lock
    path: string
    fd: cint
    size: int64
    maxBytes: int64
    keep: int
    sync*: bool
    dirDirty*: bool
      ## a file was opened or renamed in the directory since its last successful fsync
    midLine: bool
      ## the file does not end with a newline: the next line must not be glued to what is there
    lastWarn: float
    writeHook*: proc(fd: cint, p: string): int {.gcsafe.}
      ## a test replaces the write of a line
    syncDirHook*: proc(dir: string): bool {.gcsafe.}
      ## a test replaces the fsync of the directory

  Job = ref object
    line: string
    ev: Event
    taken, done, gaveUp: bool
    err: string
    started: MonoTime

  AuditLog* = ref object
    mu: Lock
    jobCond, doneCond: Cond
    sink: Sink
    timeoutMs: int
    busy, stuck, failed: bool
    job: Job
    file: LogFile
    observer*: proc(e: Event, failed: bool) {.gcsafe.}
      ## sees every event after it was written, and whether the write failed (the metrics count them)
    late*: proc(e: Event, tookMs: int, err: string) {.gcsafe.}
      ## told when a line that timed out was written after all, or failed

const
  fileMode = 0o640
  DefaultWriteTimeoutSeconds* = 10
  errTimeout = "the audit line was not written within the time limit"
  errStuck = "an earlier audit line is still waiting to be written"

proc encode*(e: Event, t: times.Time): string =
  result = "{\"time\":" & goJsonString(rfc3339Nano(t))
  if e.requestId != "":
    result.add ",\"request_id\":" & goJsonString(e.requestId)
  result.add ",\"client\":" & goJsonString(e.client)
  result.add ",\"face\":" & goJsonString(e.face)
  if e.key != "":
    result.add ",\"key\":" & goJsonString(e.key)
  result.add ",\"op\":" & goJsonString(e.op)
  if e.context != "":
    result.add ",\"context\":" & goJsonString(e.context)
  if e.tlsGroup != "":
    result.add ",\"tls_group\":" & goJsonString(e.tlsGroup)
  result.add ",\"result\":" & goJsonString(e.result) & "}\n"

# ---------------------------------------------------------------- the file

proc c_rename(a, b: cstring): cint {.importc: "rename", header: "<stdio.h>".}

proc fdWrite(fd: cint, p: string): int =
  var off = 0
  while off < p.len:
    let n = posix.write(fd, unsafeAddr p[off], p.len - off)
    if n < 0:
      if errno == EINTR:
        continue
      return if off > 0: off else: -1
    off += n
  off

proc openAppend(path: string): cint =
  ## A file that it creates gets mode 0640 whatever the umask is; a file that exists keeps its mode.
  let flags = O_WRONLY or O_APPEND or O_CREAT or O_CLOEXEC
  result = posix.open(path.cstring, flags or O_EXCL, Mode(fileMode))
  if result >= 0:
    discard fchmod(result, Mode(fileMode))
    return
  if errno == EEXIST:
    result = posix.open(path.cstring, flags, Mode(fileMode))

proc fileError(what: string): string =
  what & ": " & $strerror(errno)

proc endsMidLine(path: string, fd: cint): bool =
  ## whether the last byte of the file is not a newline (a write cut short by a power loss or a full disk); when it cannot be
  ## seen it is taken to be unfinished: an empty line costs nothing, a line glued to a piece is lost
  var st: Stat
  if fstat(fd, st) != 0:
    return true
  if st.st_size == 0:
    return false
  let r = posix.open(path.cstring, O_RDONLY or O_CLOEXEC)
  if r < 0:
    return true
  defer:
    discard posix.close(r)
  var st2: Stat
  if fstat(r, st2) != 0 or st2.st_ino != st.st_ino or st2.st_dev != st.st_dev:
    return true
  var last: char
  if pread(r, addr last, 1, st.st_size - 1) != 1:
    return true
  last != '\n'

proc openFileLocked(f: LogFile): string =
  let fd = openAppend(f.path)
  if fd < 0:
    return fileError(f.path)
  var st: Stat
  if fstat(fd, st) != 0:
    let e = fileError(f.path)
    discard posix.close(fd)
    return e
  f.fd = fd
  f.size = int64(st.st_size)
  f.midLine = S_ISREG(st.st_mode) and endsMidLine(f.path, fd)
  f.dirDirty = true # it may have been created, or another file now has the name
  ""

proc syncDir(f: LogFile): bool =
  let dir = parentDir(f.path)
  let d = if dir == "": "." else: dir
  if f.syncDirHook != nil:
    return f.syncDirHook(d)
  let fd = posix.open(d.cstring, O_RDONLY or O_CLOEXEC)
  if fd < 0:
    return false
  defer:
    discard posix.close(fd)
  fsync(fd) == 0

proc dirBarrier(f: LogFile): string =
  ## syncs the directory if something changed in it since the last time that succeeded; a failure leaves it pending
  if not f.sync or not f.dirDirty:
    return ""
  if not f.syncDir():
    return "sync the directory of the audit file: " & $strerror(errno)
  f.dirDirty = false
  ""

proc newLogFile*(path: string, maxBytes: int64, keep: int, sync: bool): LogFile =
  ## raises IOError when the file cannot be opened, or the directory cannot be synced with sync on
  result =
    LogFile(path: path, maxBytes: maxBytes, keep: max(1, keep), sync: sync, fd: -1)
  initLock(result.lock)
  let e = result.openFileLocked()
  if e != "":
    raise newException(IOError, e)
  if sync:
    let d = result.dirBarrier()
    if d != "":
      raise newException(IOError, "audit.sync: " & d)

proc rotate(f: LogFile): string =
  for i in countdown(f.keep, 1):
    let src =
      if i > 1:
        f.path & "." & $(i - 1)
      else:
        f.path
    let dst = f.path & "." & $i
    if c_rename(src.cstring, dst.cstring) != 0:
      if errno != ENOENT:
        return fileError("rename " & src) # the file is still in use
    else:
      f.dirDirty = true
  let old = f.fd
  f.fd = -1
  f.size = 0
  discard posix.close(old)
  f.openFileLocked() # the directory is synced by the write that follows (dirBarrier)

proc writeLine*(f: LogFile, p: string, warn: proc(e: string) {.gcsafe.}): string =
  ## "" or the reason; before the line is written the file is rotated when the line would pass the limit
  acquire(f.lock)
  defer:
    release(f.lock)
  if f.fd < 0:
    let e = f.openFileLocked()
    if e != "":
      return e
  if f.maxBytes > 0 and f.size > 0 and f.size + int64(p.len) > f.maxBytes:
    let e = f.rotate()
    if e != "":
      if f.fd < 0:
        return e
      if warn != nil and epochTime() - f.lastWarn > 60:
        f.lastWarn = epochTime()
        warn(e)
  let b = f.dirBarrier()
    # before the line is written: it is not answered for while the name of the file may be lost
  if b != "":
    return b
  proc raw(s: string): int =
    if f.writeHook != nil:
      f.writeHook(f.fd, s)
    else:
      fdWrite(f.fd, s)

  if f.midLine: # end the unfinished line first, so that this one can be read
    let n = raw("\n")
    if n > 0:
      f.size += n
    if n != 1:
      return fileError("write")
    f.midLine = false
  let n = raw(p)
  if n > 0:
    f.size += n
    f.midLine = p[n - 1] != '\n' # a write that was cut short
  if n != p.len:
    return fileError("write")
  if f.sync and fsync(f.fd) != 0:
    return fileError("fsync") # an error here is an error of the write
  ""

proc reopen*(f: LogFile): string =
  ## what a rename by logrotate needs; on an error the old file stays open and in use
  acquire(f.lock)
  defer:
    release(f.lock)
  let old = f.fd
  let oldSize = f.size
  let oldMid = f.midLine
  let e = f.openFileLocked()
  if e != "":
    f.fd = old
    f.size = oldSize
    f.midLine = oldMid
    return e
  if old >= 0:
    discard posix.close(old)
  ""

# ---------------------------------------------------------------- the log with its time limit

proc timedWait(cond: var Cond, lock: var Lock, ms: int): bool =
  ## false when the time is up
  var ts: Timespec
  discard clock_gettime(CLOCK_REALTIME, ts)
  let total = int64(ts.tv_nsec) + int64(ms mod 1000) * 1_000_000
  ts.tv_sec =
    posix.Time(int64(ts.tv_sec) + int64(ms div 1000) + total div 1_000_000_000)
  ts.tv_nsec = clong(total mod 1_000_000_000)
  pthread_cond_timedwait(
    cast[ptr Pthread_cond](addr cond), cast[ptr Pthread_mutex](addr lock), addr ts
  ) == 0

proc writerLoop(l: AuditLog) {.thread.} =
  {.cast(gcsafe).}:
    while true:
      acquire(l.mu)
      while l.job == nil or l.job.taken:
        wait(l.jobCond, l.mu)
      let j = l.job
      j.taken = true
      release(l.mu)
      let err = l.sink(j.line) # may block for ever: a reader that stopped reading
      acquire(l.mu)
      if j.gaveUp:
        l.stuck = false
        l.failed = err != ""
        let took = int((getMonoTime() - j.started).inMilliseconds)
        if l.late != nil:
          l.late(j.ev, took, err)
      else:
        j.done = true
        j.err = err
      l.busy = false
      l.job = nil
      broadcast(l.doneCond)
      release(l.mu)

proc newAuditLogSink*(sink: Sink, timeoutMs: int): AuditLog =
  result = AuditLog(sink: sink, timeoutMs: timeoutMs)
  initLock(result.mu)
  initCond(result.jobCond)
  initCond(result.doneCond)
  var th = create(Thread[AuditLog])
  createThread(th[], writerLoop, result)

proc newAuditLog*(
    file: string, stdout, sync: bool, maxBytes: int64 = 0, keep = 0, timeoutSec = 0
): AuditLog =
  ## no file: the audit is on standard output; a file and stdout: both (the file first). timeoutSec 0 means 10.
  var lf: LogFile = nil
  if file != "":
    lf = newLogFile(file, maxBytes, (if keep == 0: 5 else: keep), sync)
  let alsoStdout = file == "" or stdout
  let sink = proc(line: string): string {.gcsafe.} =
    if lf != nil:
      let e = lf.writeLine(
        line,
        proc(e: string) {.gcsafe.} =
          stderr.writeLine "nimhsm: audit rotation failed, the file stays in use and grows: " &
            e
        ,
      )
      if e != "":
        return e
    if alsoStdout and fdWrite(1, line) != line.len:
      return fileError("write to standard output")
    ""
  result = newAuditLogSink(
    sink, (if timeoutSec <= 0: DefaultWriteTimeoutSeconds else: timeoutSec) * 1000
  )
  result.file = lf
  result.late = proc(e: Event, tookMs: int, err: string) {.gcsafe.} =
    if err != "":
      stderr.writeLine "nimhsm: the audit line of request " & e.requestId &
        ", held up for " & $tookMs & "ms, failed: " & err
    else:
      stderr.writeLine "nimhsm: the audit line of request " & e.requestId &
        " was written late, after " & $tookMs &
        "ms: its call was refused (503); the audit can be written again"

proc finish(l: AuditLog, e: Event, err: string): bool =
  acquire(l.mu)
  l.failed = err != ""
  release(l.mu)
  if l.observer != nil:
    l.observer(e, err != "")
  err == ""

proc write*(l: AuditLog, e: Event): bool =
  ## false: the line was not written within the time limit, or could not be written; the log is then unhealthy until a write
  ## succeeds. A write that blocks does not hang the caller: after the limit the caller gets false and, while that line is
  ## still stuck, every later line gets false at once.
  let line = encode(e, getTime())
  let deadline = getMonoTime() + initDuration(milliseconds = l.timeoutMs)
  acquire(l.mu)
  if l.stuck:
    release(l.mu)
    return l.finish(e, errStuck)
  proc left(): int =
    max(0, int((deadline - getMonoTime()).inMilliseconds))

  while l.busy: # waited behind slow writes
    if left() == 0 or not timedWait(l.doneCond, l.mu, left()):
      if l.busy:
        release(l.mu)
        return l.finish(e, errTimeout)
  let j = Job(line: line, ev: e, started: getMonoTime())
  l.busy = true
  l.job = j
  signal(l.jobCond)
  while not j.done:
    if left() == 0 or not timedWait(l.doneCond, l.mu, left()):
      if not j.done:
        break
  if j.done:
    let err = j.err
    release(l.mu)
    return l.finish(e, err)
  j.gaveUp = true
  l.stuck = true
  release(l.mu)
  l.finish(e, errTimeout)

proc healthy*(l: AuditLog): bool =
  acquire(l.mu)
  result = not l.failed
  release(l.mu)

proc reopen*(l: AuditLog) =
  ## SIGHUP: the file is opened again (a plain rename by logrotate then works)
  if l.file == nil:
    return
  let e = l.file.reopen()
  if e != "":
    stderr.writeLine "nimhsm: audit file not reopened, the old one stays in use: " & e
