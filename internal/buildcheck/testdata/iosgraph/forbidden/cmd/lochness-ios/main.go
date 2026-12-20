package main

// #include <stdlib.h>
import "C"

import (
	_ "os/exec"

	_ "github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	_ "github.com/ryanthedev/lochness/internal/node/nebridge"
)

func main() { C.free(nil) }
