# Architecture

Explanation. What the parts of nim-hsm are and how a request goes through them. The long form of the rules is [SPEC.md](../SPEC.md); what was run is [STATUS.md](../STATUS.md).

## The parts

```
client (certificate or signed credential)
   | TLS 1.3 (BearSSL, nim-bearssl-tls)
   v
listener ---> HTTP/1.1 parser (strict, fuzzed) ---> a face: Transit, KMS-JSON (SigV4), REST (OAuth, JWT)
                                                        |
                                                        v
                                             policy: who may do what with which key (deny by default, rate limits)
                                                        |
                                                        v
                                            audit line, written before the answer
                                                        |
                                                        v
                                   the gate (a finite line of calls; "busy" when full)
                                                        |
                                                        v
                                  token: `soft` (a key in a file) or `pkcs11` (a card or an HSM)
```

| Part | Source | What it does |
|---|---|---|
| Listener and TLS | `server.nim`, `http1.nim`, `httpsclient.nim` | TLS 1.3 with a required client certificate (or plain HTTP on a loopback address, by a flag that says it is insecure); a strict HTTP/1.1 reader with limits |
| Faces | `transit.nim`, `kmsjson.nim`, `kmsrest.nim` | the three wire formats; each turns a request into the same operations |
| Credentials | `creds.nim`, `sigv4.nim`, `jwt.nim` | client certificate identity, AWS-style request signatures, OAuth client secrets and RSA-signed bearer tokens |
| Policy and operations | `policy.nim`, `ops.nim`, `keyops.nim` | the grants of a client (keys, operations, contexts, rates); seal, open, sign, verify, MAC |
| Sealed formats | `ecies.nim` (`ecies2`, `ecies3`, `ecies4`), `ecies5.nim` (the core; not in the service yet) | ECDH on P-256 with HKDF and an AEAD; `ecies5` is HPKE with a hybrid ML-KEM-768 and P-256 KEM |
| Crypto | `crypto.nim`, `sha3.nim` | the only place that calls the C of BearSSL (and mlkem-native inside it): thin wrappers |
| Tokens | `backend.nim`, `pkcs11tok.nim`, `p11api.nim` | a soft token (a key in a file) and a PKCS#11 token loaded with `dlopen` |
| Audit | `audit.nim` | one line for each decision, `fsync`ed before the answer; if it cannot be written, the call fails |
| Admin | `admin.nim`, `metrics.nim` | a local socket for `/status`, `/unlock` (the PIN of a card) and `/metrics` |
| Configuration | `config.nim`, `yamltree.nim` | strict YAML: an unknown or duplicate field is an error |

## Trust boundaries

1. **The network edge**: everything from a client is untrusted bytes. TLS, the HTTP reader, the JSON, the signature headers and the sealed text are parsed strictly; each of those parsers has a fuzz target ([fuzzing.md](fuzzing.md)).
2. **The service and the token**: the service asks the token for one ECDH or one signature; a private key on a card never leaves it. A key in a file (`soft`) is held in memory by the service for its life.
3. **The operator's files**: the configuration, the policy, the secrets (PIN, client secrets, keys of soft tokens) are files with checked owner and mode; a secret is never in the configuration, the environment or a log.

## Threads

One thread for each connection (the library is made for blocking sockets). The token sits behind the gate. A reload (`SIGHUP`) swaps the configuration; a connection that is open keeps the TLS configuration it was made with (a difference from hsmgate, in [SPEC.md](../SPEC.md)).
