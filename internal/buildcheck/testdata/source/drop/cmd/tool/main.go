package main

func badRun() error { return nil }

func main() {
	_ = badRun()
}
