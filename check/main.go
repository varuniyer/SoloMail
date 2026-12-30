// Command check runs the checks that docs/builds.md describes.
package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	gocichecks "Go-CI-checks"
)

// repositoryName names the copy of the checkout in the work directory.
const repositoryName = "repository"

// unprivilegedFlag starts the process that runs the checks as nobody.
const unprivilegedFlag = "-unprivileged"

func unprivilegedChecks(work string) error {
	repository := filepath.Join(work, repositoryName)
	solomail, clientTests := work+"/solomail", work+"/client-tests"
	packages := []string{".", "./report-server"}
	for _, arguments := range [][]string{
		{"get", "-u", "-t", "./..."},
		{"mod", "tidy"},
		{"build", "-o", solomail, "."},
		{"build", "-o", clientTests, "./client-tests"},
	} {
		if err := gocichecks.Run(os.Stdout, repository, nil, "go", arguments...); err != nil {
			return err
		}
	}
	runClientTest := func(log io.Writer, name string) error {
		return gocichecks.Run(log, repository, nil, clientTests, name, solomail)
	}
	checks := []gocichecks.Check{
		{Name: "static_checks", Body: func(log io.Writer) error {
			if err := gocichecks.Gofmt(log, repository); err != nil {
				return err
			}
			if err := gocichecks.Run(log, repository, nil, "go", "vet", "./..."); err != nil {
				return err
			}
			if err := gocichecks.OutsideImports(log, repository, nil, []string{"DNS-01-certificates", "PBKDF2-passwords"}, packages...); err != nil {
				return err
			}
			return gocichecks.Run(log, repository, nil, "go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./...")
		}},
		{Name: "go test ./...", Body: func(log io.Writer) error { return gocichecks.Run(log, repository, nil, "go", "test", "./...") }},
		{Name: "client-tests pebble", Body: func(log io.Writer) error { return runClientTest(log, "pebble") }},
		{Name: "client-tests every-request", Body: func(log io.Writer) error { return runClientTest(log, "every-request") }},
		{Name: "client-tests wkd", Body: func(log io.Writer) error { return runClientTest(log, "wkd") }},
		{Name: "cross_builds", Body: func(log io.Writer) error {
			for _, architecture := range gocichecks.Architectures {
				for _, program := range packages {
					if err := gocichecks.Run(log, repository, []string{"GOARCH=" + architecture}, "go", "build", "-o", os.DevNull, program); err != nil {
						return err
					}
				}
			}
			return nil
		}},
	}
	// By default Go may spend the whole fuzz time minimizing one new input, so each gets one execution.
	for _, program := range packages {
		listing, err := gocichecks.CapturedOutput(os.Stdout, repository, nil, "go", "test", "-list", ".", program)
		if err != nil {
			return err
		}
		// The list also names the other tests and ends with the package's result line.
		for _, target := range strings.Fields(listing) {
			if !strings.HasPrefix(target, "Fuzz") {
				continue
			}
			checks = append(checks, gocichecks.Check{Name: "fuzz " + target, Body: func(log io.Writer) error {
				return gocichecks.Run(log, repository, nil, "go", "test", "-run", "^$", "-fuzz", "^"+target+"$", "-fuzztime", "60s", "-fuzzminimizetime", "1x", program)
			}})
		}
	}
	return gocichecks.InParallel(checks)
}

func main() {
	gocichecks.ExitOnFailure(func() error {
		if len(os.Args) == 3 && os.Args[1] == unprivilegedFlag {
			return unprivilegedChecks(os.Args[2])
		}
		// go.mod replaces DNS-01-certificates and PBKDF2-passwords with the directories beside the repository.
		work, err := gocichecks.WorkDirectory(map[string]string{repositoryName: ".", "DNS-01-certificates": "../DNS-01-certificates", "PBKDF2-passwords": "../PBKDF2-passwords"})
		if work != "" {
			defer os.RemoveAll(work)
		}
		if err != nil {
			return err
		}
		return gocichecks.RunUnprivileged(work, unprivilegedFlag, work)
	})
}
