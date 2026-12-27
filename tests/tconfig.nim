import ./testlib
import std/[unittest, strutils]
import ../src/nimhsm/config

const minimal = """
listen: 127.0.0.1:8443
tls:
  cert: /etc/hsmgate/server.pem
  key: /etc/hsmgate/server.key
  client_ca: /etc/hsmgate/ca/ca.pem
audit: {file: /var/log/hsmgate/audit.log}
tokens:
  - {name: soft, type: soft, keys: {m1: /etc/hsmgate/soft-key.hex}}
keys:
  demo:
    versions: [{token: soft, label: m1}]
    aad: {mode: fixed}
clients:
  - name: demo
    identity: {cn: demo}
    keys:
      demo: {ops: [encrypt, decrypt], per_minute: 120}
"""

proc refused(y: string): string =
  try:
    discard parseConfig(y)
    ""
  except ConfigError as e:
    e.msg

suite "config":
  test "the minimal file of hsmgate is accepted, defaults are set":
    let c = parseConfig(minimal)
    check c.transitMount == "transit"
    check c.sealSuite == "ecies2"
    check c.metricsDetail == "basic"
    check c.clients[0].keys[0][1].perMinute == 120
  test "unknown field":
    check "field lisen not found" in refused("lisen: x\n" & minimal)
    check "field per_minutes not found" in
      refused(minimal.replace("per_minute:", "per_minutes:"))
  test "duplicate":
    check "already defined" in refused(minimal & "listen: x\n")
    check "defined twice" in
      refused(
        minimal.replace(
          "clients:\n", "clients:\n  - {name: demo, identity: {cn: other}}\n"
        )
      )
  test "two clients one identity":
    check "same identity" in
      refused(minimal & "  - name: demo2\n    identity: {cn: demo}\n")
  test "contexts need a context key":
    check "contexts only apply" in
      refused(minimal.replace("per_minute: 120", "contexts: [a/]"))
  test "limits and fips":
    check "limits:" in refused(minimal & "limits: {max_concurrent: -1}\n")
    check "no FIPS" in refused(minimal & "require_fips: true\n")
  test "require_post_quantum is taken, and not with a plain-HTTP client":
    let y = minimal.replace(
      "client_ca: /etc/hsmgate/ca/ca.pem",
      "client_ca: /etc/hsmgate/ca/ca.pem\n  require_post_quantum: true",
    )
    check parseConfig(y).tls.requirePostQuantum
    check "plain HTTP" in refused(y & "insecure_loopback_client: demo\n")
  test "typed values":
    check "into bool" in
      refused(
        minimal.replace(
          "audit: {file: /var/log/hsmgate/audit.log}", "audit: {file: /a, sync: maybe}"
        )
      )
