package main

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

// submit queues the message from me@example.org for the recipients through the submission listener.
func submit(t *testing.T, served *submissionServers, recipients []string, message string) {
	if code := send(t, connectSubmission(t, served), "me@example.org", recipients, message); code != 250 {
		t.Fatalf("the listener answered %d", code)
	}
}

func TestQueuedMessageReachesTheRelay(t *testing.T) {
	served := startSubmission(t)
	message := "From: me@example.org\r\nTo: someone@example.com\r\nSubject: relayed\r\n\r\nA line of text.\r\n.A line that begins with a dot.\r\n"
	recipients := []string{"someone@example.com", "me@example.org", "other@example.net"}
	submit(t, served, recipients, message)
	select {
	case <-served.queue.added:
	default:
		t.Error("the submission put no value in added")
	}
	queued, err := os.ReadFile(filepath.Join(served.queue.directory, fileNames(t, served.queue.directory)[1]))
	if err != nil {
		t.Fatal(err)
	}
	if wait, waits := served.queue.sendDue(); waits {
		t.Errorf("a message waits %v after the attempt", wait)
	}
	if !slices.Equal(served.fakeRelay.logins, []string{relayUser + " " + relayPassword}) {
		t.Errorf("the relay saw the logins %q", served.fakeRelay.logins)
	}
	if len(served.fakeRelay.messages) != 1 {
		t.Fatalf("the relay took %d messages", len(served.fakeRelay.messages))
	}
	relayed := served.fakeRelay.messages[0]
	if relayed.sender != "me@example.org" || !slices.Equal(relayed.recipients, recipients) {
		t.Errorf("the relay took the message from %q for %q", relayed.sender, relayed.recipients)
	}
	if relayed.content != string(queued) || !strings.HasSuffix(relayed.content, "\r\n"+message) {
		t.Errorf("the relay took %q, and the queue held %q", relayed.content, queued)
	}
	if verification := verified(t, served.resolver, []byte(relayed.content)); verification.Err != nil || verification.Domain != "example.org" {
		t.Errorf("the relayed signature of %s verifies with %v", verification.Domain, verification.Err)
	}
	if names := fileNames(t, served.queue.directory); len(names) != 0 {
		t.Errorf("the queue holds %v after the relay's 250", names)
	}
}

func TestRelayWithoutVerifiedTLSGetsNothing(t *testing.T) {
	_, otherRoots := testCertificate(t, net.IPv4(127, 0, 0, 1))
	for name, change := range map[string]func(*submissionServers){
		"a certificate under another root": func(served *submissionServers) { served.queue.relay.roots = otherRoots },
		"a certificate for another name": func(served *submissionServers) {
			_, port, _ := net.SplitHostPort(served.queue.relay.address)
			served.queue.relay.address = net.JoinHostPort("localhost", port)
		},
		"a relay in plain text": func(served *submissionServers) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			plain := smtp.NewServer(served.fakeRelay)
			plain.AllowInsecureAuth = true
			go plain.Serve(listener)
			t.Cleanup(func() { plain.Close() })
			served.queue.relay.address = listener.Addr().String()
		},
		"a closed port": func(served *submissionServers) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener.Close()
			served.queue.relay.address = listener.Addr().String()
		},
	} {
		served := startSubmission(t)
		change(served)
		submit(t, served, []string{"someone@example.com"}, "From: me@example.org\r\nSubject: kept\r\n\r\n")
		if wait, waits := served.queue.sendDue(); !waits || wait != 5*time.Minute {
			t.Errorf("with %s the next attempt comes after %v, %v", name, wait, waits)
		}
		if len(served.fakeRelay.logins) != 0 || len(served.fakeRelay.messages) != 0 {
			t.Errorf("with %s the relay saw the logins %q and took %d messages", name, served.fakeRelay.logins, len(served.fakeRelay.messages))
		}
		if names := fileNames(t, served.queue.directory); len(names) != 2 {
			t.Errorf("with %s the queue holds %v", name, names)
		}
	}
}

func TestTemporaryRefusalIsTriedAgain(t *testing.T) {
	served := startSubmission(t)
	served.fakeRelay.dataRefusals = []*smtp.SMTPError{{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The relay is busy."}}
	submit(t, served, []string{"someone@example.com"}, "From: me@example.org\r\nSubject: tried twice\r\n\r\n")
	wait, waits := served.queue.sendDue()
	if !waits || wait != 5*time.Minute || len(served.fakeRelay.messages) != 0 || len(fileNames(t, served.queue.directory)) != 2 {
		t.Fatalf("after the 451 the next attempt comes after %v, %v, the relay took %d messages, and the queue holds %v",
			wait, waits, len(served.fakeRelay.messages), fileNames(t, served.queue.directory))
	}
	// A pass before the wait has gone by leaves the relay alone.
	served.clock = served.clock.Add(wait - time.Second)
	if wait, waits := served.queue.sendDue(); !waits || wait != time.Second || len(served.fakeRelay.logins) != 1 {
		t.Errorf("one second early the next attempt comes after %v, %v, and the relay saw %d logins", wait, waits, len(served.fakeRelay.logins))
	}
	served.clock = served.clock.Add(time.Second)
	if wait, waits := served.queue.sendDue(); waits || len(served.fakeRelay.messages) != 1 || len(fileNames(t, served.queue.directory)) != 0 {
		t.Errorf("after the wait a message waits %v, %v, the relay took %d messages, and the queue holds %v",
			wait, waits, len(served.fakeRelay.messages), fileNames(t, served.queue.directory))
	}
}

func TestQueueResumesAfterARestart(t *testing.T) {
	served := startSubmission(t)
	served.fakeRelay.dataRefusals = []*smtp.SMTPError{{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The relay is busy."}}
	message := "From: me@example.org\r\nSubject: resumed\r\n\r\nA line of text.\r\n"
	submit(t, served, []string{"someone@example.com"}, message)
	if wait, waits := served.queue.sendDue(); !waits {
		t.Fatalf("a message waits %v, %v after the 451", wait, waits)
	}
	queued := fileNames(t, served.queue.directory)
	// A process that stops while it queues a message leaves files like these two.
	for _, name := range []string{"123.message", ".temporary-456"} {
		if err := os.WriteFile(filepath.Join(served.queue.directory, name), []byte("a part of a message"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := openQueue(served.queue.directory, served.queue.relay, serverName)
	if err != nil {
		t.Fatal(err)
	}
	if names := fileNames(t, reopened.directory); !slices.Equal(names, queued) {
		t.Errorf("the reopened queue holds %v in place of %v", names, queued)
	}
	if wait, waits := reopened.sendDue(); waits {
		t.Errorf("a message waits %v after the restart's attempt", wait)
	}
	if len(served.fakeRelay.messages) != 1 || !strings.HasSuffix(served.fakeRelay.messages[0].content, "\r\n"+message) {
		t.Errorf("the relay took %+v", served.fakeRelay.messages)
	}
	if names := fileNames(t, reopened.directory); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
	}
}
