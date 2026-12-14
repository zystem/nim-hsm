## The request and response the faces speak, apart from any transport.
import std/[tables, strutils]

type
  HttpRequest* = object
    meth*, path*, rawPath*, query*: string
    headers*: Table[string, string]    ## names in lower case
    body*: string
  HttpResponse* = object
    status*: int
    headers*: seq[(string, string)]
    body*: string
  Peer* = object
    verified*: bool          ## a client certificate that the service verified was shown
    certDer*: seq[byte]
    cn*, sha256*: string
    uris*: seq[string]
    tlsGroup*: string
    remoteAddr*: string

proc header*(r: HttpRequest, name: string): string = r.headers.getOrDefault(name.toLowerAscii)

proc addHeader*(r: var HttpResponse, k, v: string) = r.headers.add (k, v)
