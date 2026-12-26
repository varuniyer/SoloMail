package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
)

// wkd serves a public key that gpg made through solomail's Web Key Directory listener, and fails unless the key is at
// the path that gpg derives for its address, a second keyring imports it under the same fingerprint, and solomail
// refuses the armored key and the secret key.
func wkd(solomail, work string) error {
	const address, submissionPort, imapListenPort, policyPort = "me@example.org", "4654", "9932", "8481"
	owner, reader := work+"/owner", work+"/reader"
	if err := errors.Join(os.Mkdir(owner, 0o700), os.Mkdir(reader, 0o700)); err != nil {
		return err
	}
	gpg := func(home string, arguments ...string) ([]byte, error) {
		command := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, arguments...)...)
		command.Stderr = os.Stderr
		output, err := command.Output()
		if err != nil {
			err = fmt.Errorf("gpg %v: %w", arguments, err)
		}
		return output, err
	}
	// gpg starts an agent for each home directory, which outlives the command that needed it.
	defer func() {
		for _, home := range []string{owner, reader} {
			run(nil, "gpgconf", "--homedir", home, "--kill", "all")
		}
	}()
	if _, err := gpg(owner, "--quick-generate-key", "Me <"+address+">", "default", "default", "never"); err != nil {
		return err
	}
	for _, export := range [][]string{
		{"--output", work + "/public.pgp", "--export", address},
		{"--output", work + "/armored.asc", "--armor", "--export", address},
		{"--output", work + "/secret.pgp", "--export-secret-keys", address},
	} {
		if _, err := gpg(owner, export...); err != nil {
			return err
		}
	}
	start := func(running *serverGroup, keyFile string) error {
		return running.serve("me", mePassword, nil, "-listen", "127.0.0.1:2529", "-submission-listen", "127.0.0.1:"+submissionPort,
			"-imap-listen", "127.0.0.1:"+imapListenPort, "-data-directory", work+"/data", "-hostname", "mail.example.org", "-recipients", address,
			"-relay", "localhost:1", "-relay-user", "unused", "-relay-password", work+"/me-password", "-dkim-domain", "example.org",
			"-mta-sts-listen", "127.0.0.1:"+policyPort, "-pgp-public-key", keyFile)
	}
	for _, refused := range []string{work + "/armored.asc", work + "/secret.pgp"} {
		running, err := newServers(solomail, work)
		if err == nil {
			err = start(running, refused)
		}
		if err != nil {
			return err
		}
		if err := running.await(policyPort); err == nil {
			running.stop()
			return errors.New("solomail served " + refused)
		}
	}
	running, err := newServers(solomail, work)
	if err != nil {
		return err
	}
	if err := start(running, work+"/public.pgp"); err != nil {
		return err
	}
	defer running.stop()
	if err := running.await(policyPort); err != nil {
		return err
	}
	listing, err := gpg(owner, "--with-wkd-hash", "--list-keys", address)
	if err != nil {
		return err
	}
	hash := regexp.MustCompile(`(?m)^ +([a-z0-9]{32})@example\.org$`).FindSubmatch(listing)
	if hash == nil {
		return fmt.Errorf("gpg listed no Web Key Directory hash: %s", listing)
	}
	response, err := http.Get("http://127.0.0.1:" + policyPort + "/.well-known/openpgpkey/example.org/hu/" + string(hash[1]) + "?l=me")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	served, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the key's path answered %s", response.Status)
	}
	if err := os.WriteFile(work+"/served.pgp", served, 0o600); err != nil {
		return err
	}
	if _, err := gpg(reader, "--import", work+"/served.pgp"); err != nil {
		return err
	}
	fingerprints := func(home string) ([]byte, error) {
		listing, err := gpg(home, "--with-colons", "--fingerprint", "--list-keys", address)
		return bytes.Join(regexp.MustCompile(`(?m)^fpr:.*$`).FindAll(listing, -1), []byte("\n")), err
	}
	owned, err := fingerprints(owner)
	if err != nil {
		return err
	}
	imported, err := fingerprints(reader)
	if err != nil {
		return err
	}
	if len(owned) == 0 || !bytes.Equal(owned, imported) {
		return fmt.Errorf("the second keyring holds %q in place of %q", imported, owned)
	}
	fmt.Println("gpg imported its key from the path of its address in solomail's Web Key Directory")
	return nil
}
