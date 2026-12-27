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
      if kind == pcDir and extractFilename(p).startsWith(prefix & "-"):
        dirs.add p
  dirs.sort()
  if dirs.len > 0:
    dirs[^1]
  else:
    ""

# a release build: the pinned sources of tools/release/pins.json, made by `tools/release/release.py deps DIR`, and nothing else
let pinned = getEnv("NIMHSM_DEPS")
if pinned != "":
  switch("path", pinned / "bearssl_tls" / "src")
  switch("path", pinned / "bearssl")
  switch("path", pinned / "yaml")
else:
  for name in ["bearssl_tls", "yaml"]:
    let d = newest(name)
    if d != "":
      switch("path", d)
  # bearssl_tls 0.2.0 or later is not in the packages of this machine: a checkout of a tag (v0.3.4 is pinned for a release), named by
  # NIMHSM_BEARSSL_TLS, comes first when it is set
  let tlsSrc = getEnv("NIMHSM_BEARSSL_TLS")
  if tlsSrc != "":
    switch("path", tlsSrc / "src")
  let bs = newest("bearssl-0.3.1.4")
  if bs != "":
    switch("path", bs)
switch("path", thisDir() / "src")
