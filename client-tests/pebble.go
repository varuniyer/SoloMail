package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"syscall"

	"PBKDF2-passwords/pseudoterminal"
)

func copyFile(source, destination string) error {
	information, err := os.Stat(source)
	if err != nil {
		return err
	}
	content, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(destination, content, information.Mode().Perm())
}

// pebble runs solomail against Pebble, Let's Encrypt's ACME test server, and its challenge test server. It builds
// both from Pebble's newest release, and TestPebble then runs with them in namespaces of its own.
func pebble(solomail, work string) error {
	release, err := newestTag("https://github.com/letsencrypt/pebble.git", "v*")
	if err != nil {
		return err
	}
	if err := clone("https://github.com/letsencrypt/pebble.git", release, work+"/pebble"); err != nil {
		return err
	}
	testFiles := work + "/files"
	if err := os.Mkdir(testFiles, 0o755); err != nil {
		return err
	}
	static := []string{"CGO_ENABLED=0"}
	if err := run(static, "go", "build", "-C", work+"/pebble", "-o", testFiles+"/", "./cmd/pebble", "./cmd/pebble-challtestsrv"); err != nil {
		return err
	}
	if err := run(static, "go", "test", "-c", "-o", testFiles+"/solomail-test", "."); err != nil {
		return err
	}
	hash, err := pseudoterminal.Hash(solomail, mePassword)
	if err != nil {
		return err
	}
	// Pebble's listener serves the certificate of its test tree, which that tree's authority issued.
	if err := errors.Join(
		copyFile(work+"/pebble/test/certs/localhost/cert.pem", testFiles+"/pebble-certificate.pem"),
		copyFile(work+"/pebble/test/certs/localhost/key.pem", testFiles+"/pebble-key.pem"),
		copyFile(work+"/pebble/test/certs/pebble.minica.pem", testFiles+"/pebble-authority.pem"),
		copyFile(solomail, testFiles+"/solomail"),
		os.WriteFile(testFiles+"/password-hash", hash, 0o644),
		copyFile("/etc/resolv.conf", work+"/resolv.conf")); err != nil {
		return err
	}
	if err := run(nil, "openssl", "genpkey", "-algorithm", "ed25519", "-out", testFiles+"/dkim-key.pem"); err != nil {
		return err
	}
	// The test replaces the resolver and serves port 53, so it runs in network and mount namespaces of its own, as
	// the root of a user namespace.
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	var log bytes.Buffer
	command := exec.Command(executable, "pebble-namespace", work+"/resolv.conf", testFiles)
	command.Env = append(os.Environ(), "SOLOMAIL_PEBBLE="+testFiles)
	command.Stdout, command.Stderr = io.MultiWriter(os.Stdout, &log), os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := command.Run(); err != nil {
		return fmt.Errorf("TestPebble: %w", err)
	}
	if !regexp.MustCompile(`(?m)^--- PASS: TestPebble `).Match(log.Bytes()) {
		return errors.New("TestPebble did not pass")
	}
	fmt.Println("solomail obtained, served, and renewed its certificates with Pebble " + release)
	return nil
}

func pebbleNamespace(resolverConfiguration, testFiles string) error {
	// Private mounts keep the resolver's bind mount out of the host's mount namespace.
	if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := run(nil, "ip", "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := syscall.Mount(resolverConfiguration, "/etc/resolv.conf", "", syscall.MS_BIND, ""); err != nil {
		return err
	}
	test := testFiles + "/solomail-test"
	return syscall.Exec(test, []string{test, "-test.run", "^TestPebble$", "-test.timeout", "10m", "-test.v"}, os.Environ())
}
