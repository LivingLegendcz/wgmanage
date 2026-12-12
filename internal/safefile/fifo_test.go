package safefile

import "syscall"

func mkfifo(p string) error { return syscall.Mkfifo(p, 0600) }
