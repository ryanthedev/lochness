package main

import (
	"io"

	"github.com/ryanthedev/lochness/internal/cli"
)

// run is the whole program; main only maps its result to the exit code.
// Exit codes: 0 done or --help, 1 error, 2 usage error.
func run(args []string, stdout, stderr io.Writer) int {
	return cli.Run(args, stdout, stderr, cli.Deps{})
}
