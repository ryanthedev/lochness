# Security

## Reporting a vulnerability

Report vulnerabilities privately. Do not open a public issue.

Use GitHub's private vulnerability reporting: on the repository, open
Security > Advisories > Report a vulnerability.

Please include:

- the lochness commit you tested (`git rev-parse HEAD`);
- which part is affected: `lochness-server`, `lochnessd`, `lochness`, or the iOS app;
- the steps to reproduce, and what an attacker gains.

Fixes land on `main`. There are no release branches, so only the latest
`main` is supported.

## Security model in brief

The details are in [`docs/install.md`](docs/install.md).

- **Control channel.** Nodes talk to the server over Noise IK, which is
  encrypted, authenticated, and forward secret. Without TLS, the first
  `/key` fetch is trust on first use; pin the key with `--server-key`, or
  serve TLS, to close that gap.
- **The coordination server is trusted.** Whoever holds its machine or
  database can change the ACL policy, and so who may reach whom and who may
  log in over mesh SSH, on nodes where root turned SSH on. It cannot turn
  SSH on for a node or read SSH session traffic, which is end to end. See
  "What a compromised coordination server can do" in `docs/install.md`.
- **Linked servers** are trusted only for the nodes they export. See "What
  a linked server can and cannot do" in `docs/install.md`.
- **Secrets.** Pre-auth keys are never printed or logged after they are
  created. `--authkey-file` refuses a file with group or world permissions.
  Admin API keys are stored hashed.
- **Local access.** The admin API listens on a unix socket or loopback
  only, unless TLS is on. The `lochnessd` socket admits root, lochnessd's
  own user, and the members of its socket group.
