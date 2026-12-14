switch("threads", "on")
switch("mm", "atomicArc")
switch("panics", "on")

# Local development without `nimble setup` (the nimble solver cannot resolve the pinned git
# dependency of bearssl_tls offline): take the newest installed copy of each package.
import std/[os, algorithm, strutils]
let pkgs = getHomeDir() / ".nimble" / "pkgs2"
proc newest(prefix: string): string =
  var dirs: seq[string]
  if dirExists(pkgs):
    for kind, p in walkDir(pkgs):
      if kind == pcDir and extractFilename(p).startsWith(prefix & "-"): dirs.add p
  dirs.sort()
  if dirs.len > 0: dirs[^1] else: ""
for name in ["bearssl_tls", "yaml"]:
  let d = newest(name)
  if d != "": switch("path", d)
# bearssl_tls 0.2.0 (the key exchange of a connection, X25519MLKEM768) is on its main but not released: a checkout of the commit
# bf57e0a or later, named by NIMHSM_BEARSSL_TLS, comes first when it is set
let tlsSrc = getEnv("NIMHSM_BEARSSL_TLS")
if tlsSrc != "": switch("path", tlsSrc / "src")
let bs = newest("bearssl-0.3.1.4")
if bs != "": switch("path", bs)
switch("path", thisDir() / "src")
