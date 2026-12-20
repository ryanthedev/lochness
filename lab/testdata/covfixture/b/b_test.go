package b

import "testing"

func TestQuad(t *testing.T) {
	if Quad(3) != 12 || Quad(-1) != 0 {
		t.Fatal("Quad")
	}
}
