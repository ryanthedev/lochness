# Errors and logging

These rules apply to every lochness package. `internal/buildcheck` enforces the two rules that a syntax check can catch and a typed check for dropped errors (see "What buildcheck enforces"). Reviews check the rest.

## 1. How logging works

- **The logging port is one func.** A component takes `Logf func(format string, args ...any)` in its config. A nil `Logf` discards everything. Phase 2 adds `internal/kernel/logf` with the alias `logf.Func` and `logf.Or(f)`, which returns a discarding func for nil. The alias is not a named type, so it stays assignable to tailscale's `logger.Logf` for `derpserver.New` and `derp.NewClient`. Importers name that package `lf`, because many files already have locals, parameters or a func called `logf`.
- **No levels and no framework.** There is no slog and no structured fields. Nothing found so far needs them, and a printf func crosses plan 4's Swift bridge simply.
- **Each component prefixes its own lines**, for example `connmgr: ` or `derprelay: `.
- **Cmds own the `log.Logger`.** `lochness-server` builds it in `cli.serve` with the prefix `lochness-server: `. `lochnessd` builds it in `cmd/lochnessd` with the prefix `lochnessd: `. A core's prefix, and lochnessd's RFC 3339 UTC timestamp with milliseconds (placed before `lochnessd: `), are added at that wiring with `logf.With` (Phase 2 adds `With`, Phase 11 adds the stamp). They are never added inside a core.
- **The node core's only logging port is that func value.** Plan 4's Swift bridge supplies its own func, so the core must not assume stderr, a daemon or a file.

## 2. What every failure line carries

A failure line, or the error it reports, carries each item below that applies:

- the component prefix;
- the operation, as a verb phrase (`register`, `dial DERP region 2`, `write state file`);
- the peer, as its public key's `ShortString()` where the type has one (tailscale's `key.NodePublic` in adapters); lochness's own `keys.*` types have only `String()`;
- the remote address, and/or the DERP region plus the relay name;
- the cause, as `%v` of the wrapped error;
- for a retry, the attempt number and the next delay.

Example: `connmgr: send disco ping to [abc12] via 192.0.2.7:41641: sendmsg: network is unreachable`.

## 3. The HTTP rule

On any unexpected status, report:

- the status line;
- at most **256 bytes** of the body, quoted with `%q`;
- `Retry-After`, when the response has one.

The cap is `httpx.MaxErrorBody`. One exception: control reads no body on a 429, so an answer that withholds its body cannot delay the Retry-After wait. An absent `Retry-After` and `Retry-After: 0` are different facts, so keep them apart (Phase 2's `httpx.StatusError.HasRetryAfter`). What to do when it is absent is the caller's policy.

## 4. Secrets that are never logged or put in errors

- **Auth keys.** Never log a pre-auth key; log its key ID only. `wire.RegisterRequest`, `localapi.UpRequest` and `core.Prefs` have `String` and `GoString` methods that print the key as `[redacted]`. JSON encoding is unchanged. `fmt` cannot call methods through an unexported field, so `%+v` of a struct holding one of them in an unexported field still prints the key: format such a struct field by field.
- **Private keys:** node, machine, disco and DERP mesh keys, including the relay's `key.DERPMesh` mesh key.
- **Noise keys:** static, ephemeral and session.
- **Key file contents and UAPI dumps.** A UAPI config holds `private_key=`.
- **URL userinfo, all of it.** Format a user-supplied URL string with `redact.URL` (`internal/kernel/redact`), which replaces everything before the last `@` but the scheme, and parse or judge it only after `redact.StripUserinfo`. `(*url.URL).Redacted()` is not enough: it keeps the user name, and a password holding `/`, `?`, `#` or `%` ends up in the port, the path or `url.Parse`'s own error text. Never wrap a raw `*url.Error`, because its message carries the whole URL.
- **Request bodies of `/up`**, which carry the auth key.
- **TLS private keys** (`serve --tls-key`). The certificate reloader logs only the file names and the load error.

Public keys and server keys are not secrets. Print them with `ShortString()` or `String()`.

## 5. Hot paths and repeats

- **No per-packet log lines.** A dropped packet is counted in the component's `Stats`.
- **A failure that repeats** goes through `logf.Failures` (Phase 7). It logs at counts 1, 2, 4, 8 and so on, so n failures make about log2(n) lines.
- **A self-healing site** (the store, a mesh link, a socket) calls `Recover` on its first success and logs `recovered after N failures`.
  - A link that can connect and then die at once counts as recovered only once a connection has stayed up a while (derprelay's mesh client: 10 s). Until then each short-lived connection is one more failure of the same outage, so a flapping link logs at counts 1, 2, 4, ... and one recovery, not a lost line and a recovered line per retry.
- **An attacker-driven site** (handshake failures, capacity refusals, control refusals after the handshake (one throttle per refusal counter), control connections the client breaks after the handshake (hang-ups, stalls, truncated requests, failed response writes), STUN answers, uid denials, pool exhaustion, Register refusals, malformed packets) uses the cumulative count and never calls `Recover`. A reset on success would let interleaved good traffic defeat the throttle.
- **A persistent error** is logged when it changes, through `logf.Changed` (Phase 7), not on every check (e.g. a TLS certificate pair that no longer loads: logged once per distinct error, the last good pair kept).
- **Three throttles that TLS made necessary (plan 3 Phase 2, task 43):**
  - **`http.Server.ErrorLog`** of httpapi and adminapi goes through `logf.ThrottledWriter`, one `logf.Failures` per server: every TLS handshake error ("http: TLS handshake error from ...": a scanner, a client with the wrong CA) is a line a client caused, so lines 1, 2, 4, ... are logged, each with ` (line N)`, the message text kept. 1000 failed handshakes make 10 lines.
  - **Map stream errors after `OpenStream`** (the node sent data on its stream; the stream broke) are `clientFault`s with one throttle per class, like the refusals after the handshake; each line keeps the remote address and ends with `(failure N)`.
  - **Upstream `derpserver`'s logger** is `logf.PerFormat`: at most one line per format string per 10 s after the first, the next logged line ending with `(N similar lines suppressed)`, for up to 256 formats (more share one budget). A mesh link that flaps 10 times a second for 60 s makes at most 7 lines of each format. Our own derprelay lines are not limited by it.
- **One event is logged at one layer.** For example, the server core logs Register refusals, and wireguard-go logs the data-send errors that connmgr returns to it. The layer above does not log them again.
  - One known exception: a DERP connection that `derprelay` refuses in `Hijack` (the relay filled up or closed after the handler's checks) is logged by derprelay through its `Logf` and also by `derpserver.Handler` as `Hijack failed: ...` through the global `log` package, which derprelay cannot redirect.

## 6. Errors

- **Wrap with `%w` and name the operation:** `fmt.Errorf("write state file %s: %w", path, err)`.
- **Never replace a cause with a fixed message** unless the error type keeps the cause through `Unwrap`.
- **A deliberate drop states its reason in a same-line comment.** The convention is `_ = f() // drop: <reason>`. If the drop is on a counted path, it is also counted.
- **A CLI's own messages go through `cliflag.Say`.** A failed write of a diagnostic or progress line to the terminal has nowhere left to be reported, so `Say` drops it, in one place. A command's result (what a script reads: `lochness ip`, `lochness status`, `lochnessd --print-node-key`, the server CLI's `init`, `key`, `preauthkey create`, `nodes delete`) is written with its error checked, and a failed write exits 1.
- **Close what may fail through `logf.Close`** (`lf.Close(logf, "DERP relay", relay)`), which logs `closing <what>: <err>`.
- **Check a deferred `Close` on a file that was written.** A failed close can lose the data.

## What buildcheck enforces

`buildcheck.CheckSource` runs from `TestDW_1_4_BoundaryRealTree`, so `make test` and `make gate` fail on a violation. Both rules are **syntactic only**: they read each file's AST, with no type information. They check non-test `.go` files under `internal/` and `cmd/`. Generated files (`// Code generated ... DO NOT EDIT.`) and `testdata` trees are skipped.

**`RuleDrop`:** a `_ =` or `_, _ =` assignment whose right side is a call needs a non-empty comment on the statement's first or last line. A comment on the line above does not count. Conversions are not calls. Without types, a callee counts as a type when it is:

- a type literal (`[]byte(s)`, `map[K]V(m)`, `func()`, `chan`, `struct`, `interface` types);
- a pointer `(*T)`;
- a predeclared type name (`int(x)`, `any(x)`);
- a type declared in a non-test file of the same package (`T(x)`, `G[int](x)`).

Two consequences of having no types:

- A conversion to another package's type (`_ = pkg.T(x)`) looks the same as a call `pkg.F(x)`, so it needs the comment.
- A local func that shadows a predeclared type name (`func int(...)`) is read as a conversion.

**`RuleSecretLog`:** the arguments of a call to `Logf`, `logf`, `Printf`, `Println`, `Print`, `Errorf`, `Fatalf`, `Sprintf`, `Fprintf`, `Fprintln`, `Say` (`cliflag.Say`) or `say`, whatever the receiver or package, must not contain any of these identifiers:

- `AuthKey`, `authKey`, `NodePrivate`, `DiscoPrivate`, `MachinePrivate` or `meshKey`;
- a name that starts with `priv` or ends with `Priv` (case-sensitive, so `IsPrivate` passes).

String literals are never inspected. The rule matches names, not values: a secret renamed to `k` passes, and a call through a func literal or another callee name is not seen.

False positives go in `secretLogAllowlist` (`internal/buildcheck/lint.go`), keyed `file:func` (methods as `Recv.Method`), with a reason for each entry. A test fails when an entry no longer matches a hit.

Test files are out of scope, because they print throwaway keys. If tests are ever brought into scope, three `t.Fatalf` calls of a test auth key need allowlist rows: `internal/cli/cli_test.go` (two) and `cmd/lochness-server/run_test.go`.

**`RuleErrDrop` (typed):** `buildcheck.CheckErrors` runs from `TestErrDropRealTree`. It type-checks every package of the module from source, with its imports read from the export data of `go list -deps -export -compiled -json ./...` (go/types and go/importer; no new dependency), once for each of darwin/arm64 and linux/arm64 (cgo off) and, on a macOS host only (it needs Xcode's toolchain), ios/arm64 (cgo on, so `cmd/lochness-ios`'s cgo files are read through their `//line` directives). A site found on several platforms is reported once. It flags, in every non-test, non-generated file (test-support packages and `lab` tools included), a call with an error among its results (any type that implements `error`) that is:

- a bare statement: `f()`;
- deferred or started: `defer f()`, `go f()`;
- assigned to the blank identifier at its error position: `_ = f()`, `n, _ := g()`, `var _ = f()`.

Conversions and builtins are not calls. A site passes when:

- its callee is in `errCalleeAllowlist` (`internal/buildcheck/errcheck.go`), keyed by package func (`crypto/rand.Read`) or by method, under its receiver's type or the type that declares it, without the pointer and after aliases (`strings.Builder.WriteString`, `net.conn.Close` for a `*net.UDPConn`); a generic callee is named without its type arguments. The list holds writes documented never to fail, network connection and listener `Close` and `net.Conn`'s deadline setters (teardown: nothing is left to act on), and `http.Server.Close` and `derpserver.Server.Close`. A user type with a `Close` or `Write` of the same shape is still flagged;
- it is a `fmt.Fprint*` to a writer whose type is in `errWriterAllowlist`: `*bytes.Buffer` and `*strings.Builder` (never fail) and `*bufio.Writer` (a sticky error that a checked `Flush` returns). `*tabwriter.Writer` is not on it: its `Write` and `Flush` each report a write error once, so a table is built in a `bytes.Buffer` and written with `cliflag.WriteTable`;
- its statement carries `// drop: <reason>` (a non-empty reason) on its first or last line;
- it is in `errSiteAllowlist`, keyed `file:func`: a temporary entry for code another phase owns.

Every allowlist entry needs a reason, and a test fails when one no longer matches a call in the tree (the fixture, `internal/buildcheck/testdata/errcheck/mod`, does not count). The check takes about 2 s with a warm build cache and about 40 s cold (it compiles the three platforms' export data).
