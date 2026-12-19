package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	client "net/smtp"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

const (
	serverName     = "mail.example.org"
	messageBytes   = 1000
	recipientLimit = 3
	timeout        = time.Second
)

// start serves a new data directory on a loopback port, for the address me@example.org and the
// domain example.net, with a certificate made for the listener's IP address. It returns the
// listener's address, the mailbox, and a client's TLS settings that trust the certificate alone.
func start(t *testing.T) (string, *mailbox, *tls.Config) {
	opened, err := openMailbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{listener.Addr().(*net.TCPAddr).IP},
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(certificate)
	serving := smtp.NewServer(&backend{mailbox: opened, recipients: map[string]bool{"me@example.org": true, "example.net": true}})
	serving.Domain = serverName
	serving.MaxMessageBytes = messageBytes
	serving.MaxRecipients = recipientLimit
	serving.ReadTimeout = timeout
	serving.TLSConfig = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{encoded}, PrivateKey: key}}}
	go serving.Serve(listener)
	t.Cleanup(func() { serving.Close() })
	return listener.Addr().String(), opened, &tls.Config{RootCAs: trusted, ServerName: template.IPAddresses[0].String()}
}

// connect returns a connection that STARTTLS has encrypted under the settings.
func connect(t *testing.T, address string, encryption *tls.Config) *client.Client {
	connection, err := client.Dial(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	return connection
}

// send offers the server one message for the recipients and returns the code of the first reply
// that refuses a step, or 250 once the server has answered the message's last line.
func send(t *testing.T, connection *client.Client, recipients []string, message string) int {
	err := connection.Mail("sender@example.com")
	for _, recipient := range recipients {
		if err == nil {
			err = connection.Rcpt(recipient)
		}
	}
	if err == nil {
		writer, dataErr := connection.Data()
		if err = dataErr; err == nil {
			if _, err = writer.Write([]byte(message)); err != nil {
				t.Fatal(err)
			}
			err = writer.Close()
		}
	}
	var refusal *textproto.Error
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	if err != nil {
		t.Fatal(err)
	}
	return 250
}

// storedUIDs lists the UIDs of the mailbox's messages in increasing order.
func storedUIDs(t *testing.T, stored *mailbox) []uint32 {
	entries, err := os.ReadDir(stored.directory)
	if err != nil {
		t.Fatal(err)
	}
	var uids []uint32
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			uid, err := strconv.ParseUint(entry.Name(), 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			uids = append(uids, uint32(uid))
		}
	}
	slices.Sort(uids)
	return uids
}

func TestAcceptedRecipientsReachTheInbox(t *testing.T) {
	address, opened, encryption := start(t)
	connection := connect(t, address, encryption)
	for index, accepted := range []struct {
		recipients []string
		headers    string
	}{
		{[]string{"me@example.org"}, "Delivered-To: me@example.org\r\n"},
		{[]string{"any.local-part@example.net"}, "Delivered-To: any.local-part@example.net\r\n"},
		{[]string{"ME@Example.Org", "other@EXAMPLE.net"}, "Delivered-To: ME@Example.Org\r\nDelivered-To: other@EXAMPLE.net\r\n"},
	} {
		message := "Subject: message " + strconv.Itoa(index) + "\r\n\r\nA line of text.\r\n"
		if code := send(t, connection, accepted.recipients, message); code != 250 {
			t.Fatalf("the server answered %d for %v", code, accepted.recipients)
		}
		uids := storedUIDs(t, opened)
		if len(uids) != index+1 || index > 0 && uids[index] <= uids[index-1] {
			t.Fatalf("after message %d the mailbox holds the UIDs %v", index, uids)
		}
		content, err := os.ReadFile(opened.messagePath(uids[index]))
		received, found := strings.CutPrefix(string(content), accepted.headers+"Received: ")
		if _, afterReceived, _ := strings.Cut(received, "\r\n"); err != nil || !found || afterReceived != message {
			t.Errorf("UID %d holds %q, %v", uids[index], content, err)
		}
	}
}

func TestOtherRecipientsAreRefused(t *testing.T) {
	address, opened, encryption := start(t)
	for _, recipients := range [][]string{{"other@example.org"}, {"me@example.com"}, {"me@sub.example.net"}, {"postmaster"}, {"me@example.org", "me@example.com"}} {
		if code := send(t, connect(t, address, encryption), recipients, "Subject: refused\r\n\r\n"); code != 550 {
			t.Errorf("the server answered %d for %v", code, recipients)
		}
	}
	if uids := storedUIDs(t, opened); len(uids) != 0 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestMailWaitsForSTARTTLS(t *testing.T) {
	address, opened, encryption := start(t)
	connection, err := client.Dial(address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	message := "Subject: sent twice\r\n\r\n"
	if code := send(t, connection, []string{"me@example.org"}, message); code != 530 {
		t.Errorf("the server answered %d in plain text", code)
	}
	if uids := storedUIDs(t, opened); len(uids) != 0 {
		t.Errorf("the mailbox holds the UIDs %v after the plain text attempt", uids)
	}
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	if code := send(t, connection, []string{"me@example.org"}, message); code != 250 {
		t.Errorf("the server answered %d after STARTTLS", code)
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v after STARTTLS", uids)
	}
}

func TestReceivedHeaderDescribesTheConnection(t *testing.T) {
	address, opened, encryption := start(t)
	dialed, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	connection, err := client.NewClient(dialed, encryption.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Hello("client(1).example"); err != nil {
		t.Fatal(err)
	}
	// The client offers one TLS version and one cipher suite, which the header then names.
	encryption.MaxVersion = tls.VersionTLS12
	encryption.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Truncate(time.Second)
	if code := send(t, connection, []string{"me@example.org"}, "Subject: traced\r\n\r\n"); code != 250 {
		t.Fatalf("the server answered %d", code)
	}
	content, err := os.ReadFile(opened.messagePath(storedUIDs(t, opened)[0]))
	if err != nil {
		t.Fatal(err)
	}
	_, received, _ := strings.Cut(string(content), "\r\n")
	received, _, _ = strings.Cut(received, "\r\n")
	date, found := strings.CutPrefix(received, fmt.Sprintf("Received: from client?1?.example (%s) by %s with ESMTPS (TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); ", dialed.LocalAddr(), serverName))
	stamped, err := time.Parse(time.RFC1123Z, date)
	if !found || err != nil || stamped.Before(before) || stamped.After(time.Now()) {
		t.Errorf("the message begins with %q, %v", received, err)
	}
}

func TestMessageSizeLimit(t *testing.T) {
	address, opened, encryption := start(t)
	connection := connect(t, address, encryption)
	if _, advertised := connection.Extension("SIZE"); advertised != strconv.Itoa(messageBytes) {
		t.Errorf("the server advertises the size %q", advertised)
	}
	if code := send(t, connection, []string{"me@example.org"}, strings.Repeat("a", messageBytes-3)+"\r\n"); code != 250 {
		t.Errorf("the server answered %d for a message of %d bytes", code, messageBytes-1)
	}
	if code := send(t, connect(t, address, encryption), []string{"me@example.org"}, strings.Repeat("a", messageBytes-2)+"\r\n"); code != 552 {
		t.Errorf("the server answered %d for a message of %d bytes", code, messageBytes)
	}
	entries, err := os.ReadDir(opened.directory)
	if err != nil || len(entries) != 2 {
		t.Errorf("the mailbox directory holds %v, %v", entries, err)
	}
}

func TestRecipientLimit(t *testing.T) {
	address, opened, encryption := start(t)
	recipients := slices.Repeat([]string{"me@example.org"}, recipientLimit)
	if code := send(t, connect(t, address, encryption), recipients, "Subject: at the limit\r\n\r\n"); code != 250 {
		t.Errorf("the server answered %d for %d recipients", code, recipientLimit)
	}
	if code := send(t, connect(t, address, encryption), append(recipients, "me@example.org"), "Subject: over the limit\r\n\r\n"); code != 452 {
		t.Errorf("the server answered %d for %d recipients", code, recipientLimit+1)
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestIdleConnectionEnds(t *testing.T) {
	address, _, encryption := start(t)
	connection := connect(t, address, encryption)
	connected := time.Now()
	if _, _, err := connection.Text.ReadCodeLine(421); err != nil {
		t.Fatal(err)
	}
	if idle := time.Since(connected); idle < timeout {
		t.Errorf("the server ended the connection after %v", idle)
	}
}
