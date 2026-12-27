## A strict YAML tree over NimYAML's event parser. The DOM of NimYAML drops duplicate keys,
## so the tree is built here from the events: every mapping keeps its pairs in order.
import yaml/[parser, data, stream]

type
  NodeKind* = enum
    nkScalar
    nkSeq
    nkMap

  Node* = ref object
    line*: int
    case kind*: NodeKind
    of nkScalar:
      text*: string
      quoted*: bool
    of nkSeq:
      items*: seq[Node]
    of nkMap:
      pairs*: seq[(string, Node)]

  YamlError* = object of CatchableError

proc fail(line: int, msg: string) {.noreturn.} =
  raise newException(YamlError, "line " & $line & ": " & msg)

proc isNull*(n: Node): bool =
  n.kind == nkScalar and not n.quoted and n.text in ["", "~", "null", "Null", "NULL"]

proc parseYaml*(src: string): Node =
  ## The first document; an empty file is an empty mapping.
  var stack: seq[Node]
  var keys: seq[string] # pending key per open mapping ("" none)
  var haveKey: seq[bool]
  var root: Node
  var docs = 0
  proc attach(n: Node, line: int) =
    if stack.len == 0:
      root = n
      return
    let top = stack[^1]
    case top.kind
    of nkSeq:
      top.items.add n
    of nkMap:
      if not haveKey[^1]:
        if n.kind != nkScalar:
          fail(line, "a mapping key must be a plain scalar")
        for (k, _) in top.pairs:
          if k == n.text:
            fail(line, "mapping key \"" & n.text & "\" already defined")
        keys[^1] = n.text
        haveKey[^1] = true
      else:
        top.pairs.add (keys[^1], n)
        haveKey[^1] = false
    else:
      discard

  let p = initYamlParser()
  try:
    for e in p.parse(src):
      let line = int(e.startPos.line)
      case e.kind
      of yamlStartDoc:
        inc docs
        if docs > 1:
          fail(line, "more than one document")
      of yamlStartMap:
        let n = Node(kind: nkMap, line: line)
        if e.mapProperties.anchor != yAnchorNone:
          fail(line, "anchors are not supported")
        attach(n, line)
        stack.add n
        keys.add ""
        haveKey.add false
      of yamlStartSeq:
        let n = Node(kind: nkSeq, line: line)
        if e.seqProperties.anchor != yAnchorNone:
          fail(line, "anchors are not supported")
        attach(n, line)
        stack.add n
        keys.add ""
        haveKey.add false
      of yamlEndMap, yamlEndSeq:
        discard stack.pop
        discard keys.pop
        discard haveKey.pop
      of yamlScalar:
        if e.scalarProperties.anchor != yAnchorNone:
          fail(line, "anchors are not supported")
        attach(
          Node(
            kind: nkScalar,
            line: line,
            text: e.scalarContent,
            quoted:
              e.scalarStyle in {ssSingleQuoted, ssDoubleQuoted, ssLiteral, ssFolded},
          ),
          line,
        )
      of yamlAlias:
        fail(line, "aliases are not supported")
      else:
        discard
  except YamlError:
    raise
  except CatchableError as ex:
    raise newException(YamlError, ex.msg)
  if root == nil or root.isNull:
    return Node(kind: nkMap, line: 1)
  root
