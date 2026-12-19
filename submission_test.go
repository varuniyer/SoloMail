package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	client "net/smtp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"golang.org/x/crypto/bcrypt"
)

const (
	testUser     = "me"
	testPassword = "a password of the test"
)

// startSubmission serves submission on a loopback port over TLS for the test's user, with
// me@example.org and example.net as imaild's own addresses. It returns the listener's address, the
// queue's directory, and a client's TLS settings that trust the listener's certificate alone.
func startSubmission(t *testing.T) (string, string, *tls.Config) {
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	queue := t.TempDir()
	serving := smtp.NewServer(&submission{account: account{user: testUser, passwordHash: passwordHash}, recipients: map[string]bool{"me@example.org": true, "example.net": true}, queue: queue})
	serving.Domain = serverName
	serving.MaxMessageBytes = messageBytes
	serving.ReadTimeout = timeout
	go serving.Serve(listener)
	t.Cleanup(func() { serving.Close() })
	return listener.Addr().String(), queue, &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
}

// connectSubmission returns a connection to the submission listener that gave the HELO name
// client.example and logged in as the test's user.
func connectSubmission(t *testing.T, address string, encryption *tls.Config) *client.Client {
	dialed, err := tls.Dial("tcp", address, encryption)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := client.NewClient(dialed, encryption.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	if err := connection.Hello("client.example"); err != nil {
		t.Fatal(err)
	}
	if err := connection.Auth(client.PlainAuth("", testUser, testPassword, encryption.ServerName)); err != nil {
		t.Fatal(err)
	}
	return connection
}

// fileNames lists the names of the directory's entries in increasing order.
func fileNames(t *testing.T, directory string) []string {
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestSubmittedMessageIsQueuedBeforeTheReply(t *testing.T) {
	address, queue, encryption := startSubmission(t)
	connection := connectSubmission(t, address, encryption)
	if offered, mechanisms := connection.Extension("AUTH"); !offered || mechanisms != "PLAIN" {
		t.Errorf("the listener offers AUTH %q, %v", mechanisms, offered)
	}
	if offered, _ := connection.Extension("STARTTLS"); offered {
		t.Error("the listener offers STARTTLS")
	}
	before := time.Now().Truncate(time.Second)
	message := "From: Me <me@example.org>\r\nTo: someone@example.com\r\nSubject: submitted\r\n\r\nA line of text.\r\n.A line that begins with a dot.\r\n"
	recipients := []string{"someone@example.com", "other@example.net"}
	if code := send(t, connection, "me@example.org", recipients, message); code != 250 {
		t.Fatalf("the listener answered %d", code)
	}
	names := fileNames(t, queue)
	name, isEnvelope := strings.CutSuffix(names[0], ".envelope")
	if len(names) != 2 || !isEnvelope || names[1] != name+".message" {
		t.Fatalf("the queue holds %v", names)
	}
	encoded, err := os.ReadFile(filepath.Join(queue, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var queued envelope
	if err := json.Unmarshal(encoded, &queued); err != nil || queued.Sender != "me@example.org" || !slices.Equal(queued.Recipients, recipients) {
		t.Errorf("the envelope holds %s, %v", encoded, err)
	}
	content, err := os.ReadFile(filepath.Join(queue, names[1]))
	if err != nil {
		t.Fatal(err)
	}
	received, found := strings.CutSuffix(string(content), "\r\n"+message)
	if !found {
		t.Fatalf("the queue holds the message %q", content)
	}
	// The whole header names the server, the protocol, the TLS session, and the time.
	state, _ := connection.TLSConnectionState()
	date, found := strings.CutPrefix(received, "Received: by "+serverName+" with ESMTPSA ("+tls.VersionName(state.Version)+" "+tls.CipherSuiteName(state.CipherSuite)+"); ")
	if !found {
		t.Fatalf("the message begins with %q", received)
	}
	if stamped, err := time.Parse(time.RFC1123Z, date); err != nil || stamped.Before(before) || stamped.After(time.Now()) {
		t.Errorf("the Received header carries the date %q, %v", date, err)
	}
}

func TestSubmissionTakesTheAccountsLoginAlone(t *testing.T) {
	address, queue, encryption := startSubmission(t)
	for _, login := range []struct{ identity, user, password string }{
		{"", testUser, testPassword},
		{"", testUser, "another password"},
		{"", "another user", testPassword},
		{"another user", testUser, testPassword},
		{"", testUser, ""},
	} {
		// go-smtp's client keeps the connection after a refused login, so MAIL can follow on it.
		connection, err := smtp.DialTLS(address, encryption)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		var refusal *smtp.SMTPError
		if err := connection.Mail("me@example.org", nil); !errors.As(err, &refusal) || refusal.Code != 530 {
			t.Errorf("MAIL before the login %+v got %v", login, err)
		}
		err = connection.Auth(sasl.NewPlainClient(login.identity, login.user, login.password))
		if login.password == testPassword && login.user == testUser && login.identity == "" {
			if err != nil {
				t.Errorf("the account's login got %v", err)
			}
			if err := connection.Mail("me@example.org", nil); err != nil {
				t.Errorf("MAIL after the account's login got %v", err)
			}
			continue
		}
		if !errors.As(err, &refusal) || refusal.Code != 535 {
			t.Errorf("the login %+v got %v", login, err)
		}
		if err := connection.Mail("me@example.org", nil); !errors.As(err, &refusal) || refusal.Code != 530 {
			t.Errorf("MAIL after the login %+v got %v", login, err)
		}
	}
	if names := fileNames(t, queue); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
	}
}

func TestSubmissionTakesImaildsOwnSendersAlone(t *testing.T) {
	address, queue, encryption := startSubmission(t)
	connection := connectSubmission(t, address, encryption)
	for _, submitted := range []struct {
		sender string
		from   string
		code   int
	}{
		{"other@example.org", "From: me@example.org\r\n", 550},
		{"me@example.com", "From: me@example.org\r\n", 550},
		{"", "From: me@example.org\r\n", 550},
		{"me@example.org", "From: other@example.org\r\n", 550},
		{"me@example.org", "From: Me <me@example.com>\r\n", 550},
		{"me@example.org", "From: me@example.org, other@example.org\r\n", 550},
		{"me@example.org", "From: me@example.org\r\nFrom: me@example.org\r\n", 550},
		{"me@example.org", "", 550},
		{"me@example.org", "Subject: " + strings.Repeat("a long line ", messageBytes/12) + "\r\nFrom: me@example.org\r\n", 552},
		{"ME@Example.Org", "From: Anyone <anyone@EXAMPLE.net>\r\n", 250},
	} {
		if code := send(t, connection, submitted.sender, []string{"someone@example.com"}, submitted.from+"To: someone@example.com\r\n\r\nA line of text.\r\n"); code != submitted.code {
			t.Errorf("the listener answered %d to MAIL FROM %q with %q", code, submitted.sender, submitted.from)
		}
		if names := fileNames(t, queue); (len(names) == 2) != (submitted.code == 250) {
			t.Errorf("after MAIL FROM %q with %q the queue holds %v", submitted.sender, submitted.from, names)
		}
	}
}

func TestSubmissionListenerSpeaksTLSFromTheFirstByte(t *testing.T) {
	address, _, _ := startSubmission(t)
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("EHLO client.example\r\n")); err != nil {
		t.Fatal(err)
	}
	connection.SetReadDeadline(time.Now().Add(timeout))
	if reply, err := io.ReadAll(connection); err != nil || len(reply) != 0 {
		t.Errorf("the listener answered %q to a plain text EHLO, %v", reply, err)
	}
}
