//go:build linux

package fix

func init() { f() } // bad: built for linux only
