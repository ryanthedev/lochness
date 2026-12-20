// Package cliflag is the flag handling shared by the lochness,
// lochness-server and lochnessd command lines: Parse gives them one
// --help and one bad-flag behaviour, Fail prints a usage mistake, and
// UsageError with ExitCode maps a command's error to the exit code (0
// done, 1 error, 2 usage error). labnat, labstun and covercheck may not
// import platform, so they keep their own.
//
// Layer: platform. Imports: stdlib.
package cliflag
