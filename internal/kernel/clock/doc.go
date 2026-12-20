// Package clock declares the Clock and Timer ports used by both cores and a
// deterministic Fake.
//
// Layer: shared kernel (pure). Imports: the pure stdlib set and kernel/**.
// Never calls the wall clock in non-test code.
package clock
