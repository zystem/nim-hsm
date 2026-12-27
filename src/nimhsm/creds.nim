## The credentials of the other faces, read from the files the configuration names.
import std/[tables, strutils, options]
import ./[config, util, jwt, crypto]

type Cred* = object
  client*: string
  secret*: string
  noCert*: bool
  allowFrom*: seq[string]

type RestCred* = object
  client*, id*, stamp*: string
  secretSum*: array[32, byte]
    ## the SHA-256 of the client secret; the secret itself is not kept
  hasSecret*: bool
  pub*: RsaPub
  noCert*: bool
  allowFrom*: seq[string]

proc loadRestCreds*(cfg: Config): Table[string, RestCred] =
  for cl in cfg.clients:
    if cl.oauth.isNone:
      continue
    let o = cl.oauth.get
    var c = RestCred(
      client: cl.name, id: o.clientId, noCert: o.noCert, allowFrom: o.allowFrom
    )
    if o.secretFile != "":
      var text: string
      try:
        text = readSecretFile(o.secretFile, 256)
      except CatchableError as e:
        raise newException(
          ConfigError, "client " & cl.name & ": oauth.secret_file: " & e.msg
        )
      let sec = text.strip
      if sec.len < 32:
        raise newException(
          ConfigError,
          "client " & cl.name & ": the client secret is shorter than 32 bytes",
        )
      c.secretSum = sha256(cast[seq[byte]](sec))
      c.hasSecret = true
      wipe(text)
    else:
      try:
        c.pub = readRsaPublic(o.publicKeyFile)
      except CatchableError as e:
        raise newException(
          ConfigError, "client " & cl.name & ": oauth.public_key_file: " & e.msg
        )
    var material = @(c.secretSum)
    var audiences: seq[string]
    if c.pub != nil:
      audiences = cfg.kmsrestAudiences # only an assertion has an "aud"
      material = pubDer(c.pub)
    c.stamp = stampOf(cl.name, o.clientId, material, audiences)
    result[o.clientId] = c

proc loadSigv4Creds*(cfg: Config): Table[string, Cred] =
  for c in cfg.clients:
    if c.sigv4.isNone:
      continue
    let sv = c.sigv4.get
    var text: string
    try:
      text = readSecretFile(sv.secretFile, 256)
    except CatchableError as e:
      raise
        newException(ConfigError, "client " & c.name & ": sigv4.secret_file: " & e.msg)
    let sec = text.strip
    let shortest = if sv.noCert: 32 else: 20
    if sec.len < shortest:
      raise newException(
        ConfigError,
        "client " & c.name & ": the signing secret is shorter than " & $shortest &
          " bytes",
      )
    result[sv.accessKeyId] =
      Cred(client: c.name, secret: sec, noCert: sv.noCert, allowFrom: sv.allowFrom)
