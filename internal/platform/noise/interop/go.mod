module github.com/ryanthedev/lochness/internal/platform/noise/interop

go 1.27.4

replace github.com/ryanthedev/lochness => ../../../..

require (
	github.com/flynn/noise v1.1.0
	github.com/ryanthedev/lochness v0.0.0-00010101000000-000000000000
	tailscale.com v1.105.0-pre.0.20261122001623-1a4f4eb6ce08
)

require (
	github.com/go-json-experiment/json v0.0.0-20260820222146-c27c302e5fc3 // indirect
	go4.org/mem v0.0.0-20240501181205-ae6ca9944745 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/exp v0.0.0-20260908205506-85c1c2202aba // indirect
	golang.org/x/sys v0.50.0 // indirect
)
