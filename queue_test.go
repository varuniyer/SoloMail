package main

import (
	"io"
	"net"
	"net/mail"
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

// notices returns each message of the queue's INBOX, parsed, with its body.
func notices(t *testing.T, served *submissionServers) (headers []mail.Header, bodies []string) {
	inbox := mailboxNamed(t, served.queue.store, "INBOX")
	for _, uid := range storedUIDs(t, inbox) {
		file, err := os.Open(inbox.messagePath(uid))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		notice, err := mail.ReadMessage(file)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(notice.Body)
		if err != nil {
			t.Fatal(err)
		}
		headers, bodies = append(headers, notice.Header), append(bodies, string(body))
	}
	return headers, bodies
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
	if headers, _ := notices(t, served); len(headers) != 0 {
		t.Errorf("INBOX holds %d messages", len(headers))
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
		"a relay that stays silent": func(served *submissionServers) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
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
		if headers, _ := notices(t, served); len(headers) != 0 {
			t.Errorf("with %s INBOX holds %d messages", name, len(headers))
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
	if headers, _ := notices(t, served); len(headers) != 0 {
		t.Errorf("INBOX holds %d messages", len(headers))
	}
}

func TestRefusedMessageEndsInANotice(t *testing.T) {
	served := startSubmission(t)
	served.fakeRelay.dataRefusals = []*smtp.SMTPError{{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "The relay took this message for spam."}}
	submit(t, served, []string{"someone@example.com", "other@example.com"}, "From: me@example.org\r\nSubject: refused by the relay\r\n\r\nA line of the body.\r\n")
	if wait, waits := served.queue.sendDue(); waits {
		t.Errorf("a message waits %v after the 554", wait)
	}
	if names := fileNames(t, served.queue.directory); len(names) != 0 || len(served.fakeRelay.messages) != 0 {
		t.Errorf("the queue holds %v, and the relay took %d messages", names, len(served.fakeRelay.messages))
	}
	headers, bodies := notices(t, served)
	if len(headers) != 1 {
		t.Fatalf("INBOX holds %d messages", len(headers))
	}
	if to, from := headers[0].Get("To"), headers[0].Get("From"); to != "<me@example.org>" || !strings.Contains(from, "<MAILER-DAEMON@"+serverName+">") || headers[0].Get("Return-Path") != "<>" {
		t.Errorf("the notice goes from %q to %q", from, to)
	}
	for _, part := range []string{"someone@example.com\r\n", "other@example.com\r\n", "The relay took this message for spam.", "554", "\r\nSubject: refused by the relay\r\n", "\r\nDKIM-Signature: ", "\r\nReceived: by " + serverName} {
		if !strings.Contains(bodies[0], part) {
			t.Errorf("the notice lacks %q in %q", part, bodies[0])
		}
	}
	if strings.Contains(bodies[0], "A line of the body.") {
		t.Errorf("the notice holds the message's body in %q", bodies[0])
	}
}

func TestRefusedRecipientEndsInANotice(t *testing.T) {
	served := startSubmission(t)
	served.fakeRelay.recipientRefusals = map[string]*smtp.SMTPError{"gone@example.com": {Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "The relay knows no such user."}}
	submit(t, served, []string{"kept@example.com", "gone@example.com"}, "From: me@example.org\r\nSubject: refused in part\r\n\r\n")
	if wait, waits := served.queue.sendDue(); waits {
		t.Errorf("a message waits %v after the 550", wait)
	}
	if len(served.fakeRelay.messages) != 1 || !slices.Equal(served.fakeRelay.messages[0].recipients, []string{"kept@example.com"}) {
		t.Errorf("the relay took %+v", served.fakeRelay.messages)
	}
	if names := fileNames(t, served.queue.directory); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
	}
	_, bodies := notices(t, served)
	if len(bodies) != 1 || !strings.Contains(bodies[0], "gone@example.com\r\n") || !strings.Contains(bodies[0], "550: The relay knows no such user.") || strings.Contains(bodies[0], "kept@example.com") {
		t.Errorf("INBOX holds the notices %q", bodies)
	}
}

func TestMessageExpiresAfterThreeDays(t *testing.T) {
	served := startSubmission(t)
	served.fakeRelay.recipientRefusals = map[string]*smtp.SMTPError{"slow@example.com": {Code: 451, EnhancedCode: smtp.EnhancedCode{4, 2, 1}, Message: "The relay asks to try this recipient later."}}
	submit(t, served, []string{"kept@example.com", "slow@example.com"}, "From: me@example.org\r\nSubject: expired in part\r\n\r\n")
	began := served.clock
	var waited []time.Duration
	for {
		wait, waits := served.queue.sendDue()
		if !waits {
			break
		}
		if len(waited) == 100 {
			t.Fatalf("the queue still waits after the waits %v", waited)
		}
		if headers, _ := notices(t, served); len(headers) != 0 || len(fileNames(t, served.queue.directory)) != 2 {
			t.Fatalf("%v after the submission INBOX holds %d messages and the queue holds %v", served.clock.Sub(began), len(headers), fileNames(t, served.queue.directory))
		}
		waited = append(waited, wait)
		served.clock = served.clock.Add(wait)
	}
	// Each wait is at least as long as the one before it, up to four hours, and the last one ends at three days.
	for index, wait := range waited[:len(waited)-1] {
		if index > 0 && wait < waited[index-1] || wait > 4*time.Hour {
			t.Errorf("wait %d of %v took %v", index, waited, wait)
		}
	}
	if waited[0] != 5*time.Minute || slices.Max(waited) != 4*time.Hour || served.clock.Sub(began) != 3*24*time.Hour {
		t.Errorf("the attempts ended %v after the submission with the waits %v", served.clock.Sub(began), waited)
	}
	if len(served.fakeRelay.logins) != len(waited)+1 {
		t.Errorf("the relay saw %d logins around %d waits", len(served.fakeRelay.logins), len(waited))
	}
	if len(served.fakeRelay.messages) != 1 || !slices.Equal(served.fakeRelay.messages[0].recipients, []string{"kept@example.com"}) {
		t.Errorf("the relay took %+v", served.fakeRelay.messages)
	}
	_, bodies := notices(t, served)
	if len(bodies) != 1 || !strings.Contains(bodies[0], "slow@example.com\r\n") || !strings.Contains(bodies[0], "for three days") ||
		!strings.Contains(bodies[0], "451: The relay asks to try this recipient later.") || strings.Contains(bodies[0], "kept@example.com") {
		t.Errorf("INBOX holds the notices %q", bodies)
	}
	if names := fileNames(t, served.queue.directory); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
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
	reopened, err := openQueue(served.queue.directory, served.queue.relay, serverName, served.queue.store)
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

func TestSavedFailureEndsInANoticeWithoutTheRelay(t *testing.T) {
	served := startSubmission(t)
	// A process that stops after it saved the relay's answer leaves an envelope like this one.
	if err := os.WriteFile(filepath.Join(served.queue.directory, "123.message"), []byte("Subject: answered before the restart\r\n\r\nA line of the body.\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveJSON(filepath.Join(served.queue.directory, "123.envelope"),
		envelope{Sender: "me@example.org", Queued: served.clock, Failed: []failedRecipient{{"gone@example.com", "The relay refused the message for this recipient: a saved reply"}}}); err != nil {
		t.Fatal(err)
	}
	if wait, waits := served.queue.sendDue(); waits {
		t.Errorf("a message waits %v", wait)
	}
	if len(served.fakeRelay.logins) != 0 {
		t.Errorf("the relay saw the logins %q", served.fakeRelay.logins)
	}
	_, bodies := notices(t, served)
	if len(bodies) != 1 || !strings.Contains(bodies[0], "gone@example.com\r\nThe relay refused the message for this recipient: a saved reply\r\n") || !strings.Contains(bodies[0], "Subject: answered before the restart\r\n") {
		t.Errorf("INBOX holds the notices %q", bodies)
	}
	if names := fileNames(t, served.queue.directory); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
	}
}
