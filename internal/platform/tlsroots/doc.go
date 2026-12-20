// Package tlsroots parses the CA certificates a node or an admin client is
// told to trust (lochness up --tls-ca, nebridge tls_ca) into an
// *x509.CertPool, strictly: every PEM block must be a certificate, and a
// PEM that holds none is an error, so a wrong file (a private key, a
// certificate request, a typo'd path's empty file) is refused rather than
// silently trusted as "no extra roots". Errors name block types and
// positions, never block contents.
//
// Layer: platform. Imports: stdlib.
package tlsroots
