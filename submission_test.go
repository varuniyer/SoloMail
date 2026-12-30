package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	client "net/smtp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"golang.org/x/crypto/pbkdf2"

	pbkdf2passwords "PBKDF2-passwords"
)

const (
	testUser      = "me"
	testPassword  = "a password of the test"
	relayUser     = "me@example.org"
	relayPassword = "a password of the relay"
)

// A fakeRelay records each login as "user password" and each message that it takes. It answers
// DATA with the next of its dataRefusals while one is left, and RCPT for an address in
// recipientRefusals with that reply.
type fakeRelay struct {
	recordsMutex      sync.Mutex
	logins            []string
	messages          []relayedMessage
	dataRefusals      []*smtp.SMTPError
	recipientRefusals map[string]*smtp.SMTPError
}

type relayedMessage struct {
	sender     string
	recipients []string
	content    string
}

func (relayServer *fakeRelay) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &fakeRelaySession{relay: relayServer}, nil
}

type fakeRelaySession struct {
	relay         *fakeRelay
	authenticated bool
	message       relayedMessage
}

func (relaySession *fakeRelaySession) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

func (relaySession *fakeRelaySession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, user, password string) error {
		relaySession.relay.recordsMutex.Lock()
		defer relaySession.relay.recordsMutex.Unlock()
		relaySession.relay.logins = append(relaySession.relay.logins, user+" "+password)
		if user != relayUser || password != relayPassword {
			return smtp.ErrAuthFailed
		}
		relaySession.authenticated = true
		return nil
	}), nil
}

func (relaySession *fakeRelaySession) Mail(sender string, _ *smtp.MailOptions) error {
	if !relaySession.authenticated {
		return smtp.ErrAuthRequired
	}
	relaySession.message = relayedMessage{sender: sender}
	return nil
}

func (relaySession *fakeRelaySession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if refusal, refused := relaySession.relay.recipientRefusals[to]; refused {
		return refusal
	}
	relaySession.message.recipients = append(relaySession.message.recipients, to)
	return nil
}

func (relaySession *fakeRelaySession) Data(message io.Reader) error {
	content, err := io.ReadAll(message)
	if err != nil {
		return err
	}
	relaySession.relay.recordsMutex.Lock()
	defer relaySession.relay.recordsMutex.Unlock()
	if len(relaySession.relay.dataRefusals) > 0 {
		refusal := relaySession.relay.dataRefusals[0]
		relaySession.relay.dataRefusals = relaySession.relay.dataRefusals[1:]
		return refusal
	}
	relaySession.message.content = string(content)
	relaySession.relay.messages = append(relaySession.relay.messages, relaySession.message)
	return nil
}

func (relaySession *fakeRelaySession) Reset() {}

func (relaySession *fakeRelaySession) Logout() error {
	return nil
}

// A submissionServers holds the submission listener's address, a client's TLS settings that trust
// the listener, a resolver that publishes the listener's DKIM key, the queue with its store and
// its relay, and the clock that the queue reads.
type submissionServers struct {
	address    string
	encryption *tls.Config
	resolver   fakeResolver
	queue      *queue
	fakeRelay  *fakeRelay
	clock      time.Time
}

// startSubmission serves submission on a loopback port over TLS for the test's user and the
// addresses me@example.org and example.net, with a new data directory and a fake relay that the
// queue trusts and logs in to.
func startSubmission(t *testing.T) *submissionServers {
	passwordHash, err := pbkdf2passwords.DollarFirst.Hash(testPassword, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	account, err := accountOf(testUser, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	startedServers := &submissionServers{fakeRelay: &fakeRelay{}, clock: time.Now()}
	var listeners [2]net.Listener
	var pools [2]*x509.CertPool
	for index := range listeners {
		var certificate tls.Certificate
		certificate, pools[index] = testCertificate(t, net.IPv4(127, 0, 0, 1))
		if listeners[index], err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	startedServers.queue, err = openQueue(filepath.Join(data.directory, queueName), relay{address: listeners[1].Addr().String(), user: relayUser, password: relayPassword, roots: pools[1], timeout: timeout}, serverName, data)
	if err != nil {
		t.Fatal(err)
	}
	startedServers.queue.now = func() time.Time { return startedServers.clock }
	key, record := signingKey(t)
	serving := &server{largeMessages: newLargeMessages(2), hostname: serverName, messageBytes: messageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout, account: &account,
		newSession: (&submission{recipients: map[string]bool{"me@example.org": true, "example.net": true}, signer: dkimSigner{"example.org", "selector", key}, queue: startedServers.queue}).newSession}
	go serving.serve(listeners[0])
	t.Cleanup(func() { listeners[0].Close() })
	relaying := smtp.NewServer(startedServers.fakeRelay)
	relaying.Domain = serverName
	relaying.MaxMessageBytes = messageBytes
	relaying.ReadTimeout = timeout
	go relaying.Serve(listeners[1])
	t.Cleanup(func() { relaying.Close() })
	startedServers.address = listeners[0].Addr().String()
	startedServers.encryption = &tls.Config{RootCAs: pools[0], ServerName: "127.0.0.1"}
	startedServers.resolver = fakeResolver{records: map[string][]string{"selector._domainkey.example.org": {record}}}
	return startedServers
}

// connectSubmission returns a connection to the submission listener that gave the HELO name
// client.example and logged in as the test's user.
func connectSubmission(t *testing.T, startedServers *submissionServers) *client.Client {
	dialed, err := tls.Dial("tcp", startedServers.address, startedServers.encryption)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := client.NewClient(dialed, startedServers.encryption.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	if err := connection.Hello("client.example"); err != nil {
		t.Fatal(err)
	}
	if err := connection.Auth(client.PlainAuth("", testUser, testPassword, startedServers.encryption.ServerName)); err != nil {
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
	startedServers := startSubmission(t)
	connection := connectSubmission(t, startedServers)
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
	names := fileNames(t, startedServers.queue.directory)
	name, isEnvelope := strings.CutSuffix(names[0], ".envelope")
	if len(names) != 2 || !isEnvelope || names[1] != name+".message" {
		t.Fatalf("the queue holds %v", names)
	}
	encoded, err := os.ReadFile(filepath.Join(startedServers.queue.directory, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	var queued envelope
	if err := json.Unmarshal(encoded, &queued); err != nil || queued.Sender != "me@example.org" || !slices.Equal(queued.Recipients, recipients) || !queued.Queued.Equal(startedServers.clock) {
		t.Errorf("the envelope holds %s, %v", encoded, err)
	}
	content, err := os.ReadFile(filepath.Join(startedServers.queue.directory, names[1]))
	if err != nil {
		t.Fatal(err)
	}
	beforeMessage, found := strings.CutSuffix(string(content), message)
	received, signature, _ := strings.Cut(beforeMessage, "\r\n")
	if !found || !strings.HasPrefix(signature, "DKIM-Signature: ") {
		t.Fatalf("the queue holds the message %q", content)
	}
	// The whole header names the server, the protocol, the TLS session, and the time.
	state, _ := connection.TLSConnectionState()
	date, found := strings.CutPrefix(received, "Received: by "+serverName+" with ESMTPSA ("+tls.VersionName(state.Version)+" "+tls.CipherSuiteName(state.CipherSuite)+"); ")
	if !found {
		t.Fatalf("the message begins with %q", received)
	}
	if parsedDate, err := time.Parse(time.RFC1123Z, date); err != nil || parsedDate.Before(before) || parsedDate.After(time.Now()) {
		t.Errorf("the Received header carries the date %q, %v", date, err)
	}
}

func TestSubmissionTakesTheAccountsLoginAlone(t *testing.T) {
	startedServers := startSubmission(t)
	for _, login := range []struct{ identity, user, password string }{
		{"", testUser, testPassword},
		{"", testUser, "another password"},
		{"", "another user", testPassword},
		{"another user", testUser, testPassword},
		{"", testUser, ""},
	} {
		// go-smtp's client keeps the connection after a refused login, so MAIL can follow on it.
		connection, err := smtp.DialTLS(startedServers.address, startedServers.encryption)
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
	if names := fileNames(t, startedServers.queue.directory); len(names) != 0 {
		t.Errorf("the queue holds %v", names)
	}
}

func TestSubmissionTakesSolomailsOwnSendersAlone(t *testing.T) {
	startedServers := startSubmission(t)
	connection := connectSubmission(t, startedServers)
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
		if names := fileNames(t, startedServers.queue.directory); (len(names) == 2) != (submitted.code == 250) {
			t.Errorf("after MAIL FROM %q with %q the queue holds %v", submitted.sender, submitted.from, names)
		}
	}
}

func TestSubmissionListenerSpeaksTLSFromTheFirstByte(t *testing.T) {
	startedServers := startSubmission(t)
	connection, err := net.Dial("tcp", startedServers.address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("EHLO client.example\r\n")); err != nil {
		t.Fatal(err)
	}
	connection.SetReadDeadline(time.Now().Add(timeout))
	if received, err := io.ReadAll(connection); err != nil || len(received) != 0 {
		t.Errorf("the listener answered %q to a plain text EHLO, %v", received, err)
	}
}

// verified returns the result of the one DKIM signature that the message must carry.
func verified(t *testing.T, resolver fakeResolver, message []byte) *dkim.Verification {
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(message), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) { return resolver.LookupTXT(context.Background(), name) },
	})
	if err != nil || len(verifications) != 1 {
		t.Fatalf("the message carries the signatures %+v, %v", verifications, err)
	}
	return verifications[0]
}

func TestSubmittedMessageIsSigned(t *testing.T) {
	startedServers := startSubmission(t)
	message := "From: Me <me@example.org>\r\nTo: someone@example.com\r\nCc: other@example.com\r\nSubject: signed\r\nDate: Sat, 19 Dec 2026 10:00:00 +0000\r\n" +
		"Message-ID: <1@example.org>\r\nX-Unsigned: first\r\n\r\nA line of text.\r\n"
	if code := send(t, connectSubmission(t, startedServers), "me@example.org", []string{"someone@example.com"}, message); code != 250 {
		t.Fatalf("the listener answered %d", code)
	}
	content, err := os.ReadFile(filepath.Join(startedServers.queue.directory, fileNames(t, startedServers.queue.directory)[1]))
	if err != nil {
		t.Fatal(err)
	}
	verification := verified(t, startedServers.resolver, content)
	if verification.Err != nil || verification.Domain != "example.org" {
		t.Errorf("the signature of %s verifies with %v", verification.Domain, verification.Err)
	}
	for name, signatures := range map[string]int{"From": 2, "To": 1, "Cc": 1, "Subject": 1, "Date": 1, "Message-ID": 1, "Reply-To": 1, "X-Unsigned": 0} {
		if listed := len(slices.DeleteFunc(slices.Clone(verification.HeaderKeys), func(key string) bool { return !strings.EqualFold(key, name) })); listed != signatures {
			t.Errorf("the signature lists %s %d times", name, listed)
		}
	}
	// The signature covers a field that it names, the body, and the absence of a second From field
	// and of a Reply-To field, and it leaves any other field free to change.
	for changed, verifies := range map[string]bool{
		strings.Replace(string(content), "X-Unsigned: first", "X-Unsigned: second", 1):                                             true,
		strings.Replace(string(content), "Subject: signed", "Subject: changed", 1):                                                 false,
		strings.Replace(string(content), "Cc: other@example.com\r\n", "", 1):                                                       false,
		strings.Replace(string(content), "A line of text.", "Another line of text.", 1):                                            false,
		strings.Replace(string(content), "From: Me <me@example.org>", "From: another@example.com\r\nFrom: Me <me@example.org>", 1): false,
		strings.Replace(string(content), "Subject: signed", "Reply-To: another@example.com\r\nSubject: signed", 1):                 false,
	} {
		if err := verified(t, startedServers.resolver, []byte(changed)).Err; (err == nil) != verifies {
			t.Errorf("the signature verifies with %v on %q", err, changed)
		}
	}
}

func TestPasswordHash(t *testing.T) {
	first, err := pbkdf2passwords.DollarFirst.Hash(testPassword, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pbkdf2passwords.DollarFirst.Hash(testPassword, 2, nil)
	if err != nil || first == second || !strings.HasPrefix(first, "$pbkdf2-sha256$i=2$") {
		t.Errorf("two hashes of one password are %q and %q, %v", first, second, err)
	}
	// golang.org/x/crypto derives the key of this hash, so the account reads a hash that another implementation made.
	salt := []byte("a salt of the test")
	independent := "$pbkdf2-sha256$i=1000$" + base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(pbkdf2.Key([]byte(testPassword), salt, 1000, 32, sha256.New))
	for _, hash := range []string{first, second, independent} {
		hashed, err := accountOf(testUser, hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, login := range []struct {
			user, password string
			authenticates  bool
		}{{testUser, testPassword, true}, {testUser, testPassword + " ", false}, {testUser, "", false}, {"another user", testPassword, false}, {"", testPassword, false}} {
			if hashed.authenticates(login.user, login.password) != login.authenticates {
				t.Errorf("the account of %q answered %v to the login %+v", hash, !login.authenticates, login)
			}
		}
	}
	for _, malformed := range []string{"", "$2a$12$abcdefghijklmnopqrstuuJ7O3bH6yyxGmSuGB8ueQ1V8u0aEWDFm", "$pbkdf2-sha256$i=0$c2FsdA$a2V5", "$pbkdf2-sha256$i=1$c2FsdA$",
		"$pbkdf2-sha256$i=1$c2FsdA$a2V5$", "$pbkdf2-sha512$i=1$c2FsdA$a2V5", "$pbkdf2-sha256$1$c2FsdA$a2V5", "$pbkdf2-sha256$i=1$c2FsdA==$a2V5", "pbkdf2-sha256$i=1$c2FsdA$a2V5"} {
		if hashed, err := accountOf(testUser, malformed); err == nil {
			t.Errorf("accountOf returned %+v for %q", hashed, malformed)
		}
	}
}

// With TLS ended by a proxy, a connection arrives in plain text and takes a login at once.
func TestSubmissionWithTLSEndedByAProxyTakesALoginInPlainText(t *testing.T) {
	passwordHash, err := pbkdf2passwords.DollarFirst.Hash(testPassword, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	account, err := accountOf(testUser, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	queued, err := openQueue(filepath.Join(data.directory, queueName), relay{timeout: timeout}, serverName, data)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := signingKey(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go (&server{largeMessages: newLargeMessages(2), hostname: serverName, messageBytes: messageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout, account: &account, tlsEndedByProxy: true,
		newSession: (&submission{recipients: map[string]bool{"me@example.org": true}, signer: dkimSigner{"example.org", "selector", key}, queue: queued}).newSession}).serve(listener)
	connection, err := client.Dial(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	if err := connection.Hello("client.example"); err != nil {
		t.Fatal(err)
	}
	if offered, _ := connection.Extension("STARTTLS"); offered {
		t.Error("the listener offers STARTTLS")
	}
	// The client's PLAIN mechanism sends a password without TLS to a server named localhost alone.
	if err := connection.Auth(client.PlainAuth("", testUser, testPassword, "127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if code := send(t, connection, "me@example.org", []string{"someone@example.com"}, "From: me@example.org\r\n\r\nA line.\r\n"); code != 250 {
		t.Fatalf("the listener answered %d", code)
	}
	for _, name := range fileNames(t, queued.directory) {
		if !strings.HasSuffix(name, ".message") {
			continue
		}
		message, err := os.ReadFile(filepath.Join(queued.directory, name))
		if err != nil || !strings.Contains(string(message), "Received: by "+serverName+" with ESMTPSA; ") {
			t.Errorf("the queued message reads %q, %v", message, err)
		}
	}
}
