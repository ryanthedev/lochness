package main

// #include <stdlib.h>
import "C"

import (
	_ "github.com/ryanthedev/lochness/internal/kernel/keys"
	_ "github.com/ryanthedev/lochness/internal/node/nebridge"
	_ "github.com/ryanthedev/lochness/internal/platform/keyfile"
	_ "os"
)
