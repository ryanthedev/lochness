// Package buildcheck holds the checks that keep the tree honest, run by
// `make test`: the import-boundary rules (CheckBoundaries), the per-importer
// third-party allowlist (CheckThirdParty), dependency licenses
// (CheckLicenses) and the source rules of docs/errors-and-logging.md
// (CheckSource: RuleDrop, RuleSecretLog), the typed errcheck
// (CheckErrors: RuleErrDrop, go/types over `go list -export`), the iOS
// rules of plan 4
// (CheckMacOnlyTags: darwin-only files built for iOS; CheckIOSGraph:
// cmd/lochness-ios's GOOS=ios graph), the tracked-file check
// (CheckTracked: no file in the git index over 1 MiB or an ELF or
// Mach-O binary; make gate runs it uncached), plus the shared source walker
// covercheck uses. The rule
// tables mirror the plan's Context section; a new folder needs a row here.
//
// Layer: build checks. Imports: stdlib, github.com/google/licensecheck.
// Never another lochness package.
package buildcheck
