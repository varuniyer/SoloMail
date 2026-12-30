package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

const typedPassword = "a typed password"

// startHashProcess starts "solomail hash" in a session of its own whose terminal is a new
// pseudo-terminal, and returns the process, the person's side, and what the process prints.
func startHashProcess(t *testing.T) (command *exec.Cmd, person *os.File, printed *bytes.Buffer) {
	terminal, person := openTerminal(t)
	if !terminalEchoes(t, person) {
		t.Fatal("a new pseudo-terminal has its echo off")
	}
	command, printed = exec.Command(os.Args[0], "hash"), new(bytes.Buffer)
	command.Stdin, command.Stdout = terminal, printed
	command.Env = append(os.Environ(), "SOLOMAIL_TEST_RUNS_THE_COMMAND=1")
	// The session makes the pseudo-terminal the process's controlling terminal, so a typed Ctrl-C signals it.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { command.Process.Kill() })
	awaitSilence(t, person)
	return command, person, printed
}

func TestHashCommandHashesAPasswordTypedWithTheEchoOff(t *testing.T) {
	command, person, printed := startHashProcess(t)
	if _, err := person.WriteString(typedPassword + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	hashed, err := accountOf("me", strings.TrimSuffix(printed.String(), "\n"))
	if err != nil || !strings.HasPrefix(printed.String(), "$pbkdf2-sha256$i=600000$") || !hashed.authenticates("me", typedPassword) || hashed.authenticates("me", typedPassword+"\n") {
		t.Fatalf("the command printed %q, which reads with %v", printed, err)
	}
	if !terminalEchoes(t, person) {
		t.Error("the echo stayed off after the command")
	}
	// The person's side holds what the terminal showed, which TIOCINQ counts.
	var shown int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), syscall.TIOCINQ, uintptr(unsafe.Pointer(&shown))); errno != 0 || shown != 0 {
		t.Errorf("the terminal showed %d bytes, %v", shown, errno)
	}
}

func TestHashCommandTurnsTheEchoOnAgainOnASignal(t *testing.T) {
	for name, deliver := range map[string]func(*exec.Cmd, *os.File) error{
		"a typed Ctrl-C": func(_ *exec.Cmd, person *os.File) error { _, err := person.WriteString("\x03"); return err },
		"SIGTERM":        func(command *exec.Cmd, _ *os.File) error { return command.Process.Signal(syscall.SIGTERM) },
		"SIGHUP":         func(command *exec.Cmd, _ *os.File) error { return command.Process.Signal(syscall.SIGHUP) },
	} {
		t.Run(name, func(t *testing.T) {
			command, person, printed := startHashProcess(t)
			if _, err := person.WriteString("a part of a password"); err != nil {
				t.Fatal(err)
			}
			if err := deliver(command, person); err != nil {
				t.Fatal(err)
			}
			if err := command.Wait(); err == nil || printed.Len() > 0 {
				t.Errorf("the command ended with %v and printed %q", err, printed)
			}
			if !terminalEchoes(t, person) {
				t.Error("the echo stayed off after the signal")
			}
		})
	}
}

func TestHashCommandRefusesStandardInputOtherThanATerminal(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "password"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(typedPassword + "\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]io.Reader{"a pipe": strings.NewReader(typedPassword + "\n"), "a file": file, "no file": nil} {
		t.Run(name, func(t *testing.T) {
			command := exec.Command(os.Args[0], "hash")
			command.Stdin = input
			command.Env = append(os.Environ(), "SOLOMAIL_TEST_RUNS_THE_COMMAND=1")
			var printed, refusal bytes.Buffer
			command.Stdout, command.Stderr = &printed, &refusal
			if err := command.Run(); err == nil || printed.Len() > 0 || strings.Count(refusal.String(), "\n") != 1 || !strings.Contains(refusal.String(), "terminal") {
				t.Errorf("the command ended with %v, printed %q, and refused with %q", err, &printed, &refusal)
			}
		})
	}
	// The command and the test share the file's position, which a read would have moved.
	if position, err := file.Seek(0, io.SeekCurrent); err != nil || position != 0 {
		t.Errorf("the file's position is %d after the command, %v", position, err)
	}
}
