package a

// Add returns x+y, or y when x is negative.
func Add(x, y int) int {
	if x < 0 {
		return y
	}
	return x + y
}

var double = func(x int) int { return 2 * x }
