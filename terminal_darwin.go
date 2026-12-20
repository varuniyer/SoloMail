package main

import "syscall"

// These are the requests of the ioctl system call that read and write a terminal's settings.
const (
	readTerminalSettings  = syscall.TIOCGETA
	writeTerminalSettings = syscall.TIOCSETA
)

// stopProcess stops the process under SIGSTOP until a shell continues it.
func stopProcess() {
	syscall.Kill(syscall.Getpid(), syscall.SIGSTOP)
}
