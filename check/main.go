// Command check runs the checks that docs/builds.md describes.
package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// repositoryName names the copy of the checkout in the work directory.
const repositoryName = "repository"

// unprivilegedFlag starts the process that runs the checks as nobody.
const unprivilegedFlag = "-unprivileged"

func unprivilegedChecks(work string) error {
	repository := filepath.Join(work, repositoryName)
	solomail, clientTests := work+"/solomail", work+"/client-tests"
	for _, arguments := range [][]string{
		{"get", "-u", "-t", "./..."},
		{"mod", "tidy"},
		{"build", "-o", solomail, "."},
		{"build", "-o", clientTests, "./client-tests"},
	} {
		if err := run(os.Stdout, repository, nil, "go", arguments...); err != nil {
			return err
		}
	}
	runClientTest := func(log io.Writer, name string) error {
		return run(log, repository, nil, clientTests, name, solomail)
	}
	checks := []check{
		{"static_checks", func(log io.Writer) error {
			if err := gofmt(log, repository); err != nil {
				return err
			}
			if err := run(log, repository, nil, "go", "vet", "./..."); err != nil {
				return err
			}
			packages, err := capturedOutput(log, repository, nil, "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
			if err != nil {
				return err
			}
			if packages != "SoloMail" {
				return errors.New("The build imports packages from outside the standard library: " + packages)
			}
			return run(log, repository, nil, "go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./...")
		}},
		{"go test ./...", func(log io.Writer) error { return run(log, repository, nil, "go", "test", "./...") }},
		{"client-tests swaks", func(log io.Writer) error { return runClientTest(log, "swaks") }},
		// The mbsync and imaptest tests listen on the same ports.
		{"imap_port_tests", func(log io.Writer) error {
			if err := runClientTest(log, "mbsync"); err != nil {
				return err
			}
			return runClientTest(log, "imaptest")
		}},
		{"client-tests pebble", func(log io.Writer) error { return runClientTest(log, "pebble") }},
		{"python_checks", func(log io.Writer) error {
			var spamBayes bytes.Buffer
			err := run(io.MultiWriter(log, &spamBayes), repository, nil, clientTests, "spambayes")
			if err != nil {
				return err
			}
			if !regexp.MustCompile(`(?m)^--- PASS: TestSpamBayes `).Match(spamBayes.Bytes()) {
				return errors.New("TestSpamBayes failed")
			}
			pythonChecks := work + "/python-checks"
			python, spamBayesSource := work+"/python", work+"/spambayes"
			for _, command := range [][]string{
				{clientTests, "fetch-python", python},
				{python + "/bin/python3", "-m", "venv", pythonChecks},
				{pythonChecks + "/bin/pip", "install", "--quiet", "ruff", "basedpyright", "pydantic"},
				{pythonChecks + "/bin/ruff", "format", "--no-cache", "--check", "client-tests"},
				{clientTests, "fetch-spambayes", spamBayesSource},
			} {
				if err := run(log, repository, nil, command[0], command[1:]...); err != nil {
					return err
				}
			}
			return run(log, repository, []string{"PYTHONPATH=" + spamBayesSource + "/spambayes"}, pythonChecks+"/bin/basedpyright", "--warnings",
				"--pythonpath", pythonChecks+"/bin/python", "--project", "client-tests")
		}},
		{"cross_builds", func(log io.Writer) error {
			for _, architecture := range architectures {
				if err := run(log, repository, []string{"GOARCH=" + architecture}, "go", "build", "-o", work+"/solomail-linux-"+architecture, "."); err != nil {
					return err
				}
			}
			return nil
		}},
	}
	// By default Go may spend the whole fuzz time minimizing one new input, so each gets one execution.
	listing, err := capturedOutput(os.Stdout, repository, nil, "go", "test", "-list", ".", ".")
	if err != nil {
		return err
	}
	// The list also names the other tests and ends with the package's result line.
	for _, target := range strings.Fields(listing) {
		if !strings.HasPrefix(target, "Fuzz") {
			continue
		}
		checks = append(checks, check{"fuzz " + target, func(log io.Writer) error {
			return run(log, repository, nil, "go", "test", "-run", "^$", "-fuzz", "^"+target+"$", "-fuzztime", "60s", "-fuzzminimizetime", "1x", ".")
		}})
	}
	return inParallel(checks)
}

func main() {
	exitOnFailure(func() error {
		if len(os.Args) == 3 && os.Args[1] == unprivilegedFlag {
			return unprivilegedChecks(os.Args[2])
		}
		err := dnfInstall("git", "diffutils", "findutils", "util-linux", "iproute", "openssl", "openssl-devel", "zlib-ng-compat-devel", "python3", "swaks",
			"perl-Net-SSLeay", "isync", "gcc", "make", "automake", "autoconf", "libtool", "pkgconf-pkg-config", "gettext-devel", "bison", "flex", "wget2-wget")
		if err != nil {
			return err
		}
		work, err := workDirectory(map[string]string{repositoryName: "."})
		if work != "" {
			defer os.RemoveAll(work)
		}
		if err != nil {
			return err
		}
		return runUnprivileged(work, unprivilegedFlag, work)
	})
}
