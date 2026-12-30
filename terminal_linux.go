//go:build arm64 || amd64

package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

// These are the requests that read and write a terminal's settings.
const (
	readTerminalSettings  = syscall.TCGETS
	writeTerminalSettings = syscall.TCSETS
)

// stopProcess stops the process under SIGTSTP, the signal that a shell reports for Ctrl-Z, and returns
// when the process continues. os/signal keeps its handler for the signal once Notify names it, so the
// kernel gets the default action for this stop alone.
func stopProcess() {
	// The four words are the kernel's signal action.
	var defaultAction, notifyingAction [4]uintptr
	// The kernel delivers a signal that a thread sends to itself before the call returns.
	runtime.LockOSThread()
	syscall.Syscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGTSTP), uintptr(unsafe.Pointer(&defaultAction)), uintptr(unsafe.Pointer(&notifyingAction)), 8, 0, 0)
	syscall.Tgkill(syscall.Getpid(), syscall.Gettid(), syscall.SIGTSTP)
	syscall.Syscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGTSTP), uintptr(unsafe.Pointer(&notifyingAction)), 0, 8, 0, 0)
	runtime.UnlockOSThread()
}
