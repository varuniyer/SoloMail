package main

import "syscall"

// These are the requests of the ioctl system call that read and write a terminal's settings.
const (
	readTerminalSettings  = syscall.TIOCGETA
	writeTerminalSettings = syscall.TIOCSETA
)
