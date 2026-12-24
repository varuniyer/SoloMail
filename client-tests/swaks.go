package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// swaks sends mail with swaks to solomail and fails unless the INBOX holds exactly the message that swaks sent over
// verified STARTTLS to an accepted recipient, and unless a second solomail, the first one's relay, takes the message
// that swaks submits with a login.
func swaks(solomail, work string) error {
	const smtpPort, submissionPort, relaySubmissionPort = "2526", "4651", "4652"
	const password = "a password of the test"
	running, err := newServers(solomail, work)
	if err != nil {
		return err
	}
	defer running.stop()
	// The relay is a solomail whose own relay is a closed port, so each message that it takes stays in its queue.
	err = running.serve("relay-user", "a password of the relay", nil, "-listen", "127.0.0.1:2527", "-submission-listen", "127.0.0.1:"+relaySubmissionPort,
		"-imap-listen", "127.0.0.1:9932", "-data-directory", work+"/relay-data", "-hostname", "relay.example.net", "-recipients", "me@example.org",
		"-relay", "localhost:1", "-relay-user", "unused", "-relay-password", work+"/relay-user-password", "-dkim-domain", "example.net")
	if err != nil {
		return err
	}
	// SSL_CERT_FILE names the roots that Go trusts, so the server verifies the relay against the test's certificate.
	err = running.serve("me", password, []string{"SSL_CERT_FILE=" + work + "/certificate.pem"}, "-listen", "127.0.0.1:"+smtpPort,
		"-submission-listen", "127.0.0.1:"+submissionPort, "-data-directory", work+"/data", "-hostname", "mail.example.org", "-recipients", "me@example.org, example.net",
		"-relay", "localhost:"+relaySubmissionPort, "-relay-user", "relay-user", "-relay-password", work+"/relay-user-password", "-dkim-domain", "example.org")
	if err != nil {
		return err
	}
	// The hash's prefix names its algorithm and its iteration count.
	if err := requireMatches(work+"/me-password-hash", `\A\$pbkdf2-sha256\$i=600000(\$|\n|\z)`); err != nil {
		return err
	}
	if err := running.await(smtpPort, submissionPort, relaySubmissionPort); err != nil {
		return err
	}
	certificate := work + "/certificate.pem"
	// The sender's domain is under .invalid, for which DNS holds no record, so SPF and DMARC report none.
	// send passes its arguments after the third to swaks and fails unless swaks exits with the status.
	send := func(status int, recipient, body string, arguments ...string) error {
		command := exec.Command("swaks", append([]string{"--server", "localhost", "--port", smtpPort, "-4", "--helo", "client.example",
			"--from", "sender@client.invalid", "--to", recipient, "--body", body}, arguments...)...)
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		err := command.Run()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return err
		}
		if found := command.ProcessState.ExitCode(); found != status {
			return fmt.Errorf("swaks to %s exited with status %d in place of %d", recipient, found, status)
		}
		return nil
	}
	encryption := []string{"--tls", "--tls-verify", "--tls-ca-path", certificate}
	inbox := work + "/data/INBOX"

	// swaks exits with status 23 when the server refuses MAIL.
	if err := send(23, "me@example.org", "a line in plain text"); err != nil {
		return err
	}
	if err := requireEntries(inbox); err != nil {
		return err
	}
	if err := send(0, "Anyone@Example.NET", "a line from swaks", encryption...); err != nil {
		return err
	}
	err = requireMatches(inbox+"/1", `\AReturn-Path: <sender@client\.invalid>\r\nDelivered-To: Anyone@Example\.NET\r(\n|\z)`,
		`^Received: from client\.example \(127\.0\.0\.1:[0-9]*\) by mail\.example\.org with ESMTPS \(TLS`,
		`^Authentication-Results: mail\.example\.org; spf=none smtp\.mailfrom=client\.invalid; dkim=none; dmarc=none header\.from=client\.invalid`,
		`a line from swaks`)
	if err != nil {
		return err
	}
	// swaks exits with status 24 when the server refuses every recipient.
	if err := send(24, "other@example.org", "a refused line", encryption...); err != nil {
		return err
	}
	if err := requireEntries(inbox, "1"); err != nil {
		return err
	}
	err = run(nil, "swaks", "--server", "localhost", "--port", submissionPort, "-4", "--helo", "client.example", "--tls-on-connect", "--tls-verify",
		"--tls-ca-path", certificate, "--auth", "PLAIN", "--auth-user", "me", "--auth-password", password,
		"--from", "me@example.org", "--to", "someone@client.invalid", "--body", "a submitted line")
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(5 * time.Minute); requireEntries(work+"/data/queue") != nil; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			return requireEntries(work + "/data/queue")
		}
	}
	envelopes, err := files(work + "/relay-data/queue/*.envelope")
	if err != nil {
		return err
	}
	if len(envelopes) == 0 {
		return errors.New("the relay's queue holds no envelope")
	}
	if err := requireMatches(envelopes[0], `^\{"Sender":"me@example\.org","Recipients":\["someone@client\.invalid"\],`); err != nil {
		return err
	}
	err = requireMatches(strings.TrimSuffix(envelopes[0], ".envelope")+".message", `\AReceived: by relay\.example\.net with ESMTPSA( |\n|\z)`,
		`^Received: by mail\.example\.org with ESMTPSA \(TLS`, `^DKIM-Signature: a=ed25519-sha256;`, ` d=example\.org;`, `a submitted line`)
	if err != nil {
		return err
	}
	if err := requireEntries(inbox, "1"); err != nil {
		return err
	}
	fmt.Println("swaks delivered one message over STARTTLS, was refused two, and submitted one that reached the relay")
	return nil
}
