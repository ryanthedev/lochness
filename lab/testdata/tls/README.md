# Lab TLS fixtures (throwaway)

Used only by `lab/scenarios/tls.sh` (plan 3 DW-2.3), inside the lab's
network namespaces. Never use them anywhere else.

- `ca.pem`: the "lochness lab CA" (EC P-256, valid 10 years from
  2026-11-24). Its private key was deleted right after signing, so no
  other certificate can be issued under it.
- `server.pem`, `server.key`: lochness-server's certificate for the lab's
  internet address `203.0.113.1` (a documentation address, RFC 5737), signed
  by `ca.pem`. The key is public by being in this repository: it protects
  nothing outside the lab.
- `other-ca.pem`: a second CA that signed nothing here, for the "another CA
  is refused" check (its key deleted too).

Made with openssl 4.1 (`ecparam -name prime256v1`, `req -x509`, `x509 -req`
with `subjectAltName=IP:203.0.113.1`, `extendedKeyUsage=serverAuth`).
