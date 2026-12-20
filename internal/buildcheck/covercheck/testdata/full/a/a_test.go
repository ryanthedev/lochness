package a

import "testing"

func TestAdd(t *testing.T) {
	if Add(1, 2) != 3 || Add(-1, 2) != 2 || double(2) != 4 {
		t.Fatal("wrong")
	}
}
