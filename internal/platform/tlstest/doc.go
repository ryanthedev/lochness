// Package tlstest makes throwaway certificate authorities and server
// certificates for tests of the TLS paths (control, DERP, the server's
// listeners, the iOS bridge). It is test-support: buildcheck lets only
// _test.go files and internal/e2e import it.
//
// Layer: platform. Imports: stdlib.
package tlstest
