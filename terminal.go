package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

// readSecret prints the prompt to standard error and returns the line that a person types at the
// terminal while the terminal's echo is off. The terminal has its settings again when the line is complete,
// when the context ends, which is how a signal ends the read, and while a typed Ctrl-Z has stopped the process.
func readSecret(ctx context.Context, terminal *os.File, prompt string) (string, error) {
	// A stop signal waits in the channel until the terminal has its settings again.
	stops := make(chan os.Signal, 1)
	signal.Notify(stops, syscall.SIGTSTP)
	defer signal.Stop(stops)
	typed := make(chan string, 1)
	failed := make(chan error, 1)
	for reading := false; ; reading = true {
		// The settings are read after each stop, because a shell can change them while the process is stopped.
		var settings syscall.Termios
		// The ioctl that reads the settings fails for a file other than a terminal.
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), readTerminalSettings, uintptr(unsafe.Pointer(&settings))); errno != 0 {
			return "", errors.New("Standard input must be a terminal, because solomail reads a secret there with the echo off.")
		}
		withoutEcho := settings
		withoutEcho.Lflag &^= syscall.ECHO
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), writeTerminalSettings, uintptr(unsafe.Pointer(&withoutEcho))); errno != 0 {
			return "", errno
		}
		fmt.Fprint(os.Stderr, prompt)
		if !reading {
			go func() {
				line, err := bufio.NewReader(terminal).ReadString('\n')
				if err != nil {
					failed <- err
					return
				}
				typed <- strings.TrimRight(line, "\r\n")
			}()
		}
		var line string
		var err error
		stopped := false
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case err = <-failed:
		case line = <-typed:
		case <-stops:
			stopped = true
		}
		syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), writeTerminalSettings, uintptr(unsafe.Pointer(&settings)))
		if !stopped {
			// The terminal echoes no line break either, so the next line of standard error needs one.
			fmt.Fprintln(os.Stderr)
			return line, err
		}
		stopProcess()
	}
}
