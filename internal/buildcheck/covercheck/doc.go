// Command covercheck is the coverage gate behind `make cover`: it merges
// coverage profiles and fails unless every package is at 100% statements
// and no non-test file with statements is missing from the profiles.
//
// Layer: build checks. Imports: internal/buildcheck, stdlib.
package main
