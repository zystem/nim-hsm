## nim-hsm: hsmgate written again in Nim. Commands: serve, check, version.
import std/[os, strutils, posix, atomics]
import nimhsm/[config, app, server, admin, cli]

const usage =
  """nim-hsm: a policy-checked door in front of a key token (hsmgate, in Nim).

usage: nimhsm <command> [flags]

  serve     run the service
  check     load a configuration, open the tokens and list every key version; starts nothing, needs no PIN
  unlock    give a card its PIN (to the running service, over its admin socket)
  encrypt   seal a value (or the files of a directory) with a key of the service
  decrypt   open what encrypt sealed
  ping      connect to the listener (a container health check; a TCP connect, or the whole TLS handshake with a certificate that has no rights)
  version   print the version"""

var stopFlag: Atomic[bool]
var hupFlag: Atomic[bool]

proc onStop(sig: cint) {.noconv.} =
  stopFlag.store(true)

proc onHup(sig: cint) {.noconv.} =
  hupFlag.store(true)

proc die(msg: string) {.noreturn.} =
  stderr.writeLine "nimhsm: " & msg
  quit(1)

proc configPath(args: seq[string]): string =
  ## -config FILE, --config FILE, -config=FILE; default hsmgate.yaml
  result = "hsmgate.yaml"
  var i = 0
  while i < args.len:
    var a = args[i]
    if a.startsWith("--"):
      a = a[1 .. ^1]
    if a == "-config":
      if i + 1 >= args.len:
        die("flag needs an argument: -config")
      result = args[i + 1]
      i += 2
    elif a.startsWith("-config="):
      result = a["-config=".len .. ^1]
      inc i
    elif a in ["-h", "-help"]:
      echo "usage: nimhsm serve|check -config hsmgate.yaml"
      quit(0)
    else:
      stderr.writeLine "flag provided but not defined: " & a
      quit(2)

proc warnAudiences(cfg: Config) =
  for name in cfg.uncheckedAudiences:
    stderr.writeLine "nimhsm: warning: " & name &
      " is empty: the \"aud\" of a JWT is not checked there, a JWT signed for another service with the same key is taken"

proc main() =
  let args = commandLineParams()
  if args.len == 0:
    stderr.writeLine usage
    quit(2)
  case args[0]
  of "version":
    echo "nimhsm ", ProgramVersion
    echo "commit ", ProgramCommit
  of "help", "-h", "-help", "--help":
    echo usage
  of "check":
    let path = configPath(args[1 .. ^1])
    var cfg: Config
    try:
      cfg = loadConfig(path)
    except CatchableError as e:
      die(e.msg)
    warnAudiences(cfg)
    try:
      for line in describe(cfg, buildTokens(cfg)):
        echo line
    except CatchableError as e:
      die(e.msg)
    echo "configuration ok"
  of "encrypt":
    quit(runEncrypt(args[1 .. ^1]))
  of "decrypt":
    quit(runDecrypt(args[1 .. ^1]))
  of "ping":
    quit(runPing(args[1 .. ^1]))
  of "unlock":
    # nimhsm unlock -config FILE -token NAME [-pin-stdin]
    var path = "hsmgate.yaml"
    var token = ""
    var pinStdin = false
    var i = 1
    while i < args.len:
      var a = args[i]
      if a.startsWith("--"):
        a = a[1 .. ^1]
      if a == "-config" and i + 1 < args.len:
        (path = args[i + 1]; i += 2)
      elif a.startsWith("-config="):
        (path = a["-config=".len .. ^1]; inc i)
      elif a == "-token" and i + 1 < args.len:
        (token = args[i + 1]; i += 2)
      elif a.startsWith("-token="):
        (token = a["-token=".len .. ^1]; inc i)
      elif a == "-pin-stdin":
        (pinStdin = true; inc i)
      else:
        stderr.writeLine "flag provided but not defined: " & a
        quit(2)
    var cfg: Config
    try:
      cfg = loadConfig(path)
    except CatchableError as e:
      die(e.msg)
    quit(runUnlock(cfg.adminSocket, token, pinStdin))
  of "serve":
    let path = configPath(args[1 .. ^1])
    var cfg: Config
    try:
      cfg = loadConfig(path)
    except CatchableError as e:
      die(e.msg)
    warnAudiences(cfg)
    var a: App
    try:
      a = startApp(cfg)
    except CatchableError as e:
      die(e.msg)
    signal(SIGINT, onStop)
    signal(SIGTERM, onStop)
    signal(SIGHUP, onHup)
    signal(SIGPIPE, SIG_IGN)
    var where: string
    try:
      where = a.server.listen()
    except CatchableError as e:
      die(e.msg)
    stderr.writeLine "nimhsm: listening on " & where
    # the accept loop polls: it looks at the signal flags between polls
    var t: Thread[App]
    proc loop(a: App) {.thread.} =
      {.cast(gcsafe).}:
        a.server.serveLoop()

    createThread(t, loop, a)
    var adm: Admin
    var at: Thread[Admin]
    if cfg.adminSocket != "":
      adm = newAdmin(a.face, cfg.adminSocket)
      if a.metrics != nil:
        adm.metrics = proc(): string {.gcsafe.} =
          {.cast(gcsafe).}:
            a.metricsText()
      try:
        adm.listen()
      except CatchableError as e:
        die(e.msg)
      proc aloop(x: Admin) {.thread.} =
        {.cast(gcsafe).}:
          x.serveLoop()

      createThread(at, aloop, adm)
    while not stopFlag.load:
      sleep(100)
      if hupFlag.exchange(false):
        let why = a.reload(path)
        if why == "":
          stderr.writeLine "nimhsm: configuration reloaded"
          warnAudiences(a.cfg)
        else:
          stderr.writeLine "nimhsm: reload refused, nothing changed: " & why
    a.server.stop()
    if adm != nil:
      adm.stopping.store(true)
      joinThread(at)
    joinThread(t)
    a.server.waitIdle(2000)
    stderr.writeLine "nimhsm: stopped"
  else:
    stderr.writeLine usage
    quit(2)

main()
