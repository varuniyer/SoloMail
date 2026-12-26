// Command client-tests runs, from the repository's root, the tests of solomail against other programs, and fetches
// what they compare it with. Run it without arguments for its usage line.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var errUsage = errors.New("usage: go run ./client-tests swaks|mbsync|imaptest|pebble|wkd <solomail binary>, " +
	"fetch-python|fetch-spambayes <directory>, spambayes, or spam-corpus")

func run(env []string, name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Env = append(os.Environ(), env...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(command.Args, " "), err)
	}
	return nil
}

func makeWorkDirectory() (string, error) {
	return os.MkdirTemp("", "solomail-client-test.")
}

func runTest(arguments []string) error {
	if len(arguments) == 0 {
		return errUsage
	}
	name, operands := arguments[0], arguments[1:]
	serverTests := map[string]func(solomail, work string) error{"swaks": swaks, "mbsync": mbsync, "imaptest": imaptest, "pebble": pebble, "wkd": wkd}
	switch {
	case serverTests[name] != nil && len(operands) == 1:
		solomail, err := filepath.Abs(operands[0])
		if err != nil {
			return err
		}
		work, err := makeWorkDirectory()
		if err != nil {
			return err
		}
		defer os.RemoveAll(work)
		return serverTests[name](solomail, work)
	case name == "fetch-python" && len(operands) == 1:
		return fetchPython(operands[0])
	case name == "fetch-spambayes" && len(operands) == 1:
		return fetchSpamBayes(operands[0])
	case name == "spambayes" && len(operands) == 0:
		work, err := makeWorkDirectory()
		if err != nil {
			return err
		}
		defer os.RemoveAll(work)
		return spamBayes(work)
	case name == "spam-corpus" && len(operands) == 0:
		work, err := makeWorkDirectory()
		if err != nil {
			return err
		}
		defer os.RemoveAll(work)
		return spamCorpus(work)
	case name == "pebble-namespace" && len(operands) == 2:
		return pebbleNamespace(operands[0], operands[1])
	}
	return errUsage
}

func main() {
	if err := runTest(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "client-tests:", err)
		os.Exit(1)
	}
}
