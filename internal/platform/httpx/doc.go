// Package httpx holds the HTTP client helpers shared by adapters, the CLI
// and the cmds: CheckStatus turns an unexpected answer into a *StatusError
// carrying the status line, the start of the body and any Retry-After (the
// HTTP rule in docs/errors-and-logging.md), and BufferedConn reads a
// hijacked or upgraded connection through the bufio.Reader that already
// holds its first bytes.
//
// Layer: platform. Imports: stdlib.
package httpx
