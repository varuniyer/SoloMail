// Command client-tests runs, from the repository's root, a test of solomail against another program. Run it
// without arguments for its usage line.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// run runs a command with its standard output and error going to this program's.
func run(name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(command.Args, " "), err)
	}
	return nil
}

func runTest(arguments []string) error {
	serverTests := map[string]func(solomail, work string) error{"swaks": swaks, "mbsync": mbsync}
	if len(arguments) != 2 || serverTests[arguments[0]] == nil {
		return errors.New("usage: go run ./client-tests swaks|mbsync <solomail binary>")
	}
	solomail, err := filepath.Abs(arguments[1])
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "solomail-client-test.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	return serverTests[arguments[0]](solomail, work)
}

func main() {
	if err := runTest(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "client-tests:", err)
		os.Exit(1)
	}
}
