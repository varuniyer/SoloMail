package main

import (
	"bufio"
	"bytes"
	"fmt"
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
	if err != nil || hashed.iterations != 600_000 || !hashed.authenticates("me", typedPassword) || hashed.authenticates("me", typedPassword+"\n") {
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

func TestHashCommandStopsAtATypedCtrlZWithTheTerminalsSettings(t *testing.T) {
	terminal, person := openTerminal(t)
	settings := func() (read syscall.Termios) {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&read))); errno != 0 {
			t.Fatal(errno)
		}
		return read
	}
	before := settings()
	if before.Lflag&syscall.ECHO == 0 {
		t.Fatal("a new pseudo-terminal has its echo off")
	}
	stopsRead, stopsWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stopsRead.Close()
	// TestMain runs this argument as a shell with job control, whose foreground job is "solomail hash".
	shell, printed := exec.Command(os.Args[0], "job-control-shell"), new(bytes.Buffer)
	shell.Stdin, shell.Stdout, shell.ExtraFiles = terminal, printed, []*os.File{stopsWrite}
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	prompted, err := shell.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shell.Process.Kill() })
	stopsWrite.Close()
	awaitPrompt := func() {
		prompt := make([]byte, len("Password: "))
		if _, err := io.ReadFull(prompted, prompt); err != nil || string(prompt) != "Password: " {
			t.Fatalf("the command prompted with %q, %v", prompt, err)
		}
	}
	awaitPrompt()
	stops := bufio.NewReader(stopsRead)
	var hashing, stopSignal int
	if _, err := fmt.Fscanln(stops, &hashing); err != nil {
		t.Fatal(err)
	}
	if _, err := person.WriteString("\x1a"); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fscanln(stops, &stopSignal); err != nil || syscall.Signal(stopSignal) != syscall.SIGTSTP {
		t.Fatalf("the shell saw the command stop under the signal %d, %v", stopSignal, err)
	}
	if stopped := settings(); stopped != before {
		t.Fatalf("the terminal's settings are %+v while the command is stopped and were %+v before it", stopped, before)
	}
	// A shell may change the terminal's settings while a job is stopped, as this erase character stands for.
	changed := before
	changed.Cc[syscall.VERASE] = 'H' - '@'
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&changed))); errno != 0 {
		t.Fatal(errno)
	}
	if err := syscall.Kill(hashing, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	awaitPrompt()
	withoutEcho := changed
	withoutEcho.Lflag &^= syscall.ECHO
	if continued := settings(); continued != withoutEcho {
		t.Fatalf("the terminal's settings are %+v while the continued command waits, and %+v are the changed settings without the echo", continued, withoutEcho)
	}
	if _, err := person.WriteString(typedPassword + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := shell.Wait(); err != nil {
		t.Fatal(err)
	}
	hashed, err := accountOf("me", strings.TrimSuffix(printed.String(), "\n"))
	if err != nil || !hashed.authenticates("me", typedPassword) {
		t.Fatalf("the command printed %q, which reads with %v", printed, err)
	}
	if after := settings(); after != changed {
		t.Fatalf("the terminal's settings are %+v after the command and were %+v when it continued", after, changed)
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
