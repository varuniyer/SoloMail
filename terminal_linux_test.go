package main

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// openTerminal opens a pseudo-terminal and returns the side that a program reads as its terminal
// and the side that types and reads in a person's place.
func openTerminal(t *testing.T) (terminal, person *os.File) {
	person, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { person.Close() })
	// The kernel creates the terminal's side locked, and TIOCGPTN gives its number under /dev/pts.
	unlocked, number := int32(0), uint32(0)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlocked))); errno != 0 {
		t.Fatal(errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&number))); errno != 0 {
		t.Fatal(errno)
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	return terminal, person
}

// terminalEchoes tells whether the pseudo-terminal echoes what the person's side types.
func terminalEchoes(t *testing.T, person *os.File) bool {
	var settings syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&settings))); errno != 0 {
		t.Fatal(errno)
	}
	return settings.Lflag&syscall.ECHO != 0
}

// awaitSilence returns once the pseudo-terminal's echo is off.
func awaitSilence(t *testing.T, person *os.File) {
	for deadline := time.Now().Add(5 * time.Second); terminalEchoes(t, person); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the echo stayed on")
		}
	}
}

func TestReadSecretTurnsTheEchoOffForTheRead(t *testing.T) {
	terminal, person := openTerminal(t)
	type outcome struct {
		line string
		err  error
	}
	read := make(chan outcome)
	go func() {
		line, err := readSecret(context.Background(), terminal, "")
		read <- outcome{line, err}
	}()
	awaitSilence(t, person)
	if _, err := person.WriteString("a secret of the test\n"); err != nil {
		t.Fatal(err)
	}
	if got := <-read; got.line != "a secret of the test" || got.err != nil {
		t.Errorf("readSecret = %q, %v", got.line, got.err)
	}
	if !terminalEchoes(t, person) {
		t.Error("the echo stayed off after the read")
	}

	// A signal ends the command's context, so the end of the context stands for one here.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		line, err := readSecret(ctx, terminal, "")
		read <- outcome{line, err}
	}()
	awaitSilence(t, person)
	cancel()
	if got := <-read; got.err != context.Canceled {
		t.Errorf("readSecret = %q, %v under a canceled context", got.line, got.err)
	}
	if !terminalEchoes(t, person) {
		t.Error("the echo stayed off after the context ended")
	}
}

func TestReadSecretRefusesAFileOtherThanATerminal(t *testing.T) {
	reading, writing, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reading.Close()
	writing.WriteString("a secret of the test\n")
	writing.Close()
	if line, err := readSecret(context.Background(), reading, ""); err == nil {
		t.Errorf("readSecret read %q from a pipe", line)
	}
}
