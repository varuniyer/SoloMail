package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

// hashAtTerminal returns what "program hash" prints for a password typed at its prompt. The command reads a
// password from a terminal alone, so it runs with a pseudoterminal as its controlling terminal.
func hashAtTerminal(program, password string) ([]byte, error) {
	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer terminal.Close()
	var lock, number uint32
	for request, value := range map[uintptr]*uint32{syscall.TIOCSPTLCK: &lock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			return nil, errno
		}
	}
	device, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	var hash bytes.Buffer
	command := exec.Command(program, "hash")
	command.Stdin, command.Stdout, command.Stderr = device, &hash, device
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	err = command.Start()
	device.Close()
	if err != nil {
		return nil, err
	}
	// The command turns the echo off before it prompts, so the password follows the prompt's first bytes.
	prompt := make([]byte, 256)
	length, err := terminal.Read(prompt)
	if err == nil {
		_, err = io.WriteString(terminal, password+"\n")
	}
	if err != nil {
		command.Process.Kill()
		command.Wait()
		return nil, fmt.Errorf("%s hash: no prompt: %w", program, err)
	}
	// The terminal's output ends with an error once the command closes the device.
	rest, _ := io.ReadAll(terminal)
	if err := command.Wait(); err != nil {
		return nil, fmt.Errorf("%s hash: %w: %s%s", program, err, prompt[:length], rest)
	}
	return hash.Bytes(), nil
}
