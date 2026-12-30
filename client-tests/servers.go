package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"PBKDF2-passwords/pseudoterminal"
)

// serverGroup runs solomail processes for one test. work holds a certificate for localhost and 127.0.0.1 in
// certificate.pem, its key in key.pem, and a DKIM key in dkim-key.pem.
type serverGroup struct {
	solomail, work string
	processes      []*exec.Cmd
	exited         chan error
}

func newServers(solomail, work string) (*serverGroup, error) {
	err := run(nil, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
		"-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", work+"/key.pem", "-out", work+"/certificate.pem")
	if err == nil {
		err = run(nil, "openssl", "genpkey", "-algorithm", "ed25519", "-out", work+"/dkim-key.pem")
	}
	return &serverGroup{solomail: solomail, work: work, exited: make(chan error, 8)}, err
}

func (running *serverGroup) stop() {
	for _, process := range running.processes {
		process.Process.Signal(syscall.SIGTERM)
	}
	for range running.processes {
		select {
		case <-running.exited:
		case <-time.After(10 * time.Second):
			for _, process := range running.processes {
				process.Process.Kill()
			}
		}
	}
}

// serve starts a solomail for user, whose password it writes to work/<user>-password, with env added to the
// environment and flags after the ones that every server takes.
func (running *serverGroup) serve(user, password string, env []string, flags ...string) error {
	work := running.work
	if err := os.WriteFile(work+"/"+user+"-password", []byte(password+"\n"), 0o644); err != nil {
		return err
	}
	hash, err := pseudoterminal.Hash(running.solomail, password)
	if err != nil {
		return err
	}
	if err := os.WriteFile(work+"/"+user+"-password-hash", hash, 0o644); err != nil {
		return err
	}
	process := exec.Command(running.solomail, append([]string{"-user", user, "-password-hash", work + "/" + user + "-password-hash", "-dkim-selector", "selector",
		"-dkim-key", work + "/dkim-key.pem", "-certificate", work + "/certificate.pem", "-certificate-key", work + "/key.pem"}, flags...)...)
	process.Env = append(os.Environ(), env...)
	process.Stdout, process.Stderr = os.Stdout, os.Stderr
	if err := process.Start(); err != nil {
		return err
	}
	running.processes = append(running.processes, process)
	go func() { running.exited <- process.Wait() }()
	return nil
}

// await returns once each loopback port takes a connection.
func (running *serverGroup) await(ports ...string) error {
	for _, port := range ports {
		for {
			connection, err := net.Dial("tcp", "127.0.0.1:"+port)
			if err == nil {
				connection.Close()
				break
			}
			select {
			case err := <-running.exited:
				running.exited <- err
				return fmt.Errorf("a solomail ended before port %s took a connection: %v", port, err)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}

// files returns the paths that match pattern, as a shell's glob lists them.
func files(pattern string) ([]string, error) {
	matches, err := filepath.Glob(pattern)
	var visible []string
	for _, match := range matches {
		if !strings.HasPrefix(filepath.Base(match), ".") {
			visible = append(visible, match)
		}
	}
	return visible, err
}

// requireEntries fails unless directory's visible entries have exactly the names.
func requireEntries(directory string, names ...string) error {
	if _, err := os.Stat(directory); err != nil {
		return err
	}
	paths, err := files(directory + "/*")
	if err != nil {
		return err
	}
	var found []string
	for _, match := range paths {
		found = append(found, filepath.Base(match))
	}
	if strings.Join(found, "\n") != strings.Join(names, "\n") {
		return fmt.Errorf("%s holds %q in place of %q", directory, found, names)
	}
	return nil
}

// requireMatches fails unless the file holds a match of each pattern, in which ^ starts a line.
func requireMatches(name string, patterns ...string) error {
	content, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	for _, pattern := range patterns {
		if !regexp.MustCompile("(?m)" + pattern).Match(content) {
			return fmt.Errorf("%s lacks a match of %s", name, pattern)
		}
	}
	return nil
}

func requireDirectories(paths ...string) error {
	for _, path := range paths {
		information, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !information.IsDir() {
			return errors.New(path + " is not a directory")
		}
	}
	return nil
}
