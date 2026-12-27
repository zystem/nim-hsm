## Command-line flags the way Go's flag package reads them: -name value, -name=value, --name, a bool as -name or -name=true,
## the flags end at the first argument that is not one, or at --. A list flag may be repeated and takes commas.
import std/[tables, strutils, sets]

type
  FlagKind* = enum
    fkString
    fkBool
    fkList

  FlagDef* = object
    name*: string
    kind*: FlagKind
    def*, help*: string

  Flags* = object
    defs: seq[FlagDef]
    vals: Table[string, string]
    lists: Table[string, seq[string]]
    seen: HashSet[string]
    rest*: seq[string]

  FlagError* = object of CatchableError
  HelpRequested* = object of CatchableError

proc str*(name, def, help: string): FlagDef =
  FlagDef(name: name, kind: fkString, def: def, help: help)

proc flag*(name, help: string): FlagDef =
  FlagDef(name: name, kind: fkBool, def: "false", help: help)

proc list*(name, help: string): FlagDef =
  FlagDef(name: name, kind: fkList, help: help)

proc find(f: Flags, name: string): int =
  for i, d in f.defs:
    if d.name == name:
      return i
  -1

proc parseFlags*(defs: seq[FlagDef], args: seq[string]): Flags =
  result.defs = defs
  for d in defs:
    if d.kind != fkList:
      result.vals[d.name] = d.def
  var i = 0
  while i < args.len:
    var a = args[i]
    if a == "--":
      (inc i; break )
    if a.len < 2 or a[0] != '-':
      break
    a = a.strip(chars = {'-'}, trailing = false, leading = true)
    if args[i].startsWith("---") or a == "" or a[0] == '=':
      raise newException(FlagError, "bad flag syntax: " & args[i])
    var name = a
    var value = ""
    var hasValue = false
    let eq = a.find('=')
    if eq >= 0:
      name = a[0 ..< eq]
      value = a[eq + 1 .. ^1]
      hasValue = true
    if name in ["h", "help"] and result.find(name) < 0:
      raise newException(HelpRequested, "help requested")
    let k = result.find(name)
    if k < 0:
      raise newException(FlagError, "flag provided but not defined: -" & name)
    inc i
    case defs[k].kind
    of fkBool:
      if hasValue:
        case value.toLowerAscii
        of "1", "t", "true":
          result.vals[name] = "true"
        of "0", "f", "false":
          result.vals[name] = "false"
        else:
          raise newException(
            FlagError, "invalid boolean value \"" & value & "\" for -" & name
          )
      else:
        result.vals[name] = "true"
    of fkString, fkList:
      if not hasValue:
        if i >= args.len:
          raise newException(FlagError, "flag needs an argument: -" & name)
        value = args[i]
        inc i
      if defs[k].kind == fkString:
        result.vals[name] = value
      else:
        for e in value.split(','):
          if e.strip != "":
            result.lists.mgetOrPut(name, @[]).add e.strip
    result.seen.incl name
  result.rest = args[i .. ^1]

proc get*(f: Flags, name: string): string =
  f.vals.getOrDefault(name)

proc isSet*(f: Flags, name: string): bool =
  name in f.seen

proc on*(f: Flags, name: string): bool =
  f.vals.getOrDefault(name) == "true"

proc items*(f: Flags, name: string): seq[string] =
  f.lists.getOrDefault(name)

proc usage*(defs: seq[FlagDef]): string =
  for d in defs:
    result.add "  -" & d.name
    if d.kind != fkBool:
      result.add " value"
    result.add "\n    \t" & d.help
    if d.def != "" and d.def != "false":
      result.add " (default \"" & d.def & "\")"
    result.add "\n"

proc parseDuration*(s: string, outp: var float): bool =
  ## Go durations: 300ms, 3s, 1m30s, 2h; in seconds
  var i = 0
  var total = 0.0
  if s == "0":
    outp = 0
    return true
  if s.len == 0:
    return false
  while i < s.len:
    var j = i
    while j < s.len and (s[j] in Digits or s[j] == '.'):
      inc j
    if j == i:
      return false
    let num =
      try:
        parseFloat(s[i ..< j])
      except ValueError:
        return false
    var k = j
    while k < s.len and s[k] in Letters:
      inc k
    case s[j ..< k]
    of "ms":
      total += num / 1000
    of "s":
      total += num
    of "m":
      total += num * 60
    of "h":
      total += num * 3600
    else:
      return false
    i = k
  outp = total
  true
