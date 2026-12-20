package main

import "testing"

func TestRun(t *testing.T) {
	if run(nil) != 0 {
		t.Fatal("wrong")
	}
}
