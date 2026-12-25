package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// newestTag returns the newest of repository's tags that match pattern.
func newestTag(repository, pattern string) (string, error) {
	tags, err := exec.Command("git", "ls-remote", "--tags", "--refs", "--sort=-version:refname", repository, pattern).Output()
	if err != nil {
		return "", fmt.Errorf("git ls-remote %s: %w", repository, err)
	}
	first, _, _ := strings.Cut(string(tags), "\n")
	fields := strings.Split(first, "/")
	if len(fields) < 3 {
		return "", errors.New(repository + " holds no tag " + pattern)
	}
	return fields[2], nil
}

func clone(repository, release, directory string) error {
	return run(nil, "git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1", "--branch", release, repository, directory)
}

func lastLines(text string, count int) string {
	lines := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-count):], "") + "\n"
}

func build(directory, work string, configure ...string) error {
	log, err := os.Create(work + "/build.log")
	if err != nil {
		return err
	}
	defer log.Close()
	for _, arguments := range [][]string{{"./autogen.sh"}, append([]string{"./configure"}, configure...), {"make", "--jobs", strconv.Itoa(runtime.NumCPU())}} {
		command := exec.Command(arguments[0], arguments[1:]...)
		command.Dir, command.Stdout, command.Stderr = directory, log, log
		if err := command.Run(); err != nil {
			content, _ := os.ReadFile(log.Name())
			fmt.Print(lastLines(string(content), 50))
			return fmt.Errorf("%s in %s: %w", arguments[0], directory, err)
		}
	}
	return nil
}

// imaptest runs Dovecot's imaptest against solomail. It builds imaptest's newest release and the Dovecot of that
// release, runs the scripted tests, which may fail only as the list below says, and then ten clients for 20 seconds.
func imaptest(solomail, work string) error {
	// Each line below is a test group and a command that fails there, for one of two reasons.
	// solomail reports 0 RECENT and finds every message OLD, and it takes every mailbox as subscribed.
	const expectedFailures = `copy: fetch 1:3 (flags internaldate)
copy: fetch 4 (flags internaldate)
copy: noop
copy: noop
search-flags: search new
search-flags: search old
search-flags: search recent
select: examine $mailbox
select: select $mailbox
select: status $mailbox (messages recent uidnext uidvalidity unseen)
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}*`
	// imaptest allows 30 seconds for each response, and solomail answers a change after the disk holds it. The
	// server's data and imaptest's logs stay in memory, so responses arrive in time while other processes fill the disk.
	runDirectory, err := os.MkdirTemp("/dev/shm", "solomail-imaptest.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(runDirectory)
	running, err := meServer(solomail, runDirectory)
	if err != nil {
		return err
	}
	defer running.stop()
	release, err := newestTag("https://github.com/dovecot/imaptest.git", "[0-9]*")
	if err != nil {
		return err
	}
	if err := clone("https://github.com/dovecot/core.git", release, work+"/core"); err != nil {
		return err
	}
	if err := clone("https://github.com/dovecot/imaptest.git", release, work+"/imaptest"); err != nil {
		return err
	}
	// The build omits debugging information, which takes most of its disk space. -fPIC lets Fedora's linker place
	// Dovecot's static libraries in a position-independent imaptest.
	if err := build(work+"/core", work, "--without-shared-libs", "--disable-dependency-tracking", "CFLAGS=-O0 -g0 -fPIC"); err != nil {
		return err
	}
	if err := build(work+"/imaptest", work, "--with-dovecot="+work+"/core"); err != nil {
		return err
	}
	runClients := func(name string, arguments ...string) (string, int, error) {
		log, err := os.Create(runDirectory + "/" + name)
		if err != nil {
			return "", 0, err
		}
		defer log.Close()
		command := exec.Command(work+"/imaptest/src/imaptest", append([]string{"host=127.0.0.1", "port=" + imapPort, "ssl",
			"ssl_ca_file=" + runDirectory + "/certificate.pem", "user=me", "pass=" + mePassword}, arguments...)...)
		command.Dir, command.Stdout, command.Stderr = runDirectory, log, log
		err = command.Run()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return "", 0, err
		}
		content, err := os.ReadFile(log.Name())
		return string(content), command.ProcessState.ExitCode(), err
	}
	scripted, status, err := runClients("scripted.log", "test="+work+"/imaptest/src/tests")
	if err != nil {
		return err
	}
	group, failed := "", []string(nil)
	for _, line := range strings.Split(scripted, "\n") {
		if fields := strings.Fields(line); strings.HasPrefix(line, "*** Test ") {
			group = ""
			if len(fields) > 2 {
				group = fields[2]
			}
		} else if strings.HasPrefix(line, " - Command") {
			failed = append(failed, group+": "+regexp.MustCompile(`^ - Command( \(tag [0-9.]+\))?: `).ReplaceAllString(line, ""))
		}
	}
	slices.Sort(failed)
	if status != 2 || strings.Join(failed, "\n") != expectedFailures {
		fmt.Print(scripted)
		return fmt.Errorf("imaptest's scripted tests exited with status %d and failed outside the list", status)
	}
	fmt.Print(lastLines(scripted, 3))

	stress, status, err := runClients("stress.log", "mbox="+work+"/imaptest/src/tests/default.mbox", "clients=10", "secs=20")
	if err != nil {
		return err
	}
	if status != 0 {
		fmt.Print(stress)
		return fmt.Errorf("imaptest exited with status %d", status)
	}
	// imaptest reports each response that breaks the protocol or its own view of the mailbox as an error.
	var reported []string
	for _, line := range strings.Split(stress, "\n") {
		if regexp.MustCompile(`(?i)error`).MatchString(line) {
			reported = append(reported, line)
		}
	}
	if len(reported) > 0 {
		return errors.New("imaptest reported errors:\n" + strings.Join(reported, "\n"))
	}
	fmt.Print(lastLines(stress, 5))
	fmt.Println("imaptest's scripted tests failed only where the list says, and ten clients found no error in 20 seconds")
	return nil
}
