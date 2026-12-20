package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// readSecret prints the prompt to standard error and returns the line that a person types at the
// terminal while the terminal's echo is off. The echo returns when the line is complete and when
// the context ends, which is how a signal ends the read.
func readSecret(ctx context.Context, terminal *os.File, prompt string) (string, error) {
	var settings syscall.Termios
	// The ioctl that reads the settings fails for a file other than a terminal.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), readTerminalSettings, uintptr(unsafe.Pointer(&settings))); errno != 0 {
		return "", errors.New("Standard input must be a terminal, because solomail reads a secret there with the echo off.")
	}
	silent := settings
	silent.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), writeTerminalSettings, uintptr(unsafe.Pointer(&silent))); errno != 0 {
		return "", errno
	}
	defer syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), writeTerminalSettings, uintptr(unsafe.Pointer(&settings)))
	fmt.Fprint(os.Stderr, prompt)
	// The terminal echoes no line break either, so the next line of standard error needs one.
	defer fmt.Fprintln(os.Stderr)
	typed := make(chan string, 1)
	failed := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(terminal).ReadString('\n')
		if err != nil {
			failed <- err
			return
		}
		typed <- strings.TrimRight(line, "\r\n")
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case err := <-failed:
		return "", err
	case line := <-typed:
		return line, nil
	}
}
