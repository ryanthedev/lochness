package d

// Test files are out of scope, and their types do not make a conversion.
type badTestOnly int

func helper() { _ = f() }
