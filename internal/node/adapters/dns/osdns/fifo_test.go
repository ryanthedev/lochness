package osdns

import "syscall"

// mkfifo makes a FIFO at p (darwin and linux, the only hosts osdns runs on).
func mkfifo(p string) error { return syscall.Mkfifo(p, 0o644) }
