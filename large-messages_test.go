package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func boundOfOne() *largeMessages {
	return &largeMessages{held: make(chan struct{}, 1), wait: 50 * time.Millisecond}
}

func TestSMTPRefusesALongHeaderAndALargeMessageAtTheBound(t *testing.T) {
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	certificate, trusted := testCertificate(t, listener.Addr().(*net.TCPAddr).IP)
	large := boundOfOne()
	serving := &server{hostname: serverName, messageBytes: 4 * largeMessageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout,
		largeMessages: large, encryption: &tls.Config{Certificates: []tls.Certificate{certificate}},
		newSession: (&backend{hostname: serverName, store: data, recipients: map[string]bool{"me@example.org": true}, resolver: fakeResolver{}}).newSession}
	go serving.serve(listener)
	t.Cleanup(func() { listener.Close() })
	connection := connect(t, listener.Addr().String(), &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}, "client.example")
	offer := func(header, body string, code int) {
		t.Helper()
		if sent := send(t, connection, "a@example.com", []string{"me@example.org"}, "From: a@example.com\r\n"+header+"\r\n"+body); sent != code {
			t.Errorf("the server answered %d, not %d", sent, code)
		}
	}
	largeBody := strings.Repeat("a line of the body\r\n", largeMessageBytes/10)
	offer(strings.Repeat("X: y\r\n", headerBytes/6), "body\r\n", 552)
	offer("", largeBody, 250)
	offer("", largeBody, 250)
	other := largeCount{bound: large}
	other.begin()
	offer("", largeBody, 452)
	offer("", "body\r\n", 250)
	other.end()
	offer("", largeBody, 250)
}

func TestAppendCountsALargeMessage(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	serving.messageBytes, serving.largeMessages = 4*largeMessageBytes, boundOfOne()
	lines := loggedIn(t, address, encryption)
	message := "Subject: large\r\n\r\n" + strings.Repeat("a line of the body\r\n", largeMessageBytes/10)
	// appended returns the tagged reply to an APPEND whose literal skips the continuation request.
	appended := func(tag string) string {
		t.Helper()
		if _, err := io.WriteString(lines.socket, fmt.Sprintf("%s APPEND INBOX {%d+}\r\n%s\r\n", tag, len(message), message)); err != nil {
			t.Fatal(err)
		}
		return lines.response()
	}
	other := largeCount{bound: serving.largeMessages}
	other.begin()
	if reply := appended("a"); !strings.HasPrefix(reply, "a NO [UNAVAILABLE]") {
		t.Errorf("the server replied %q to a literal that skips the continuation request", reply)
	}
	if _, err := io.WriteString(lines.socket, fmt.Sprintf("b APPEND INBOX {%d}\r\n", len(message))); err != nil {
		t.Fatal(err)
	}
	if reply := lines.response(); !strings.HasPrefix(reply, "b NO [UNAVAILABLE]") {
		t.Errorf("the server replied %q to a literal that waits for the continuation request", reply)
	}
	other.end()
	for _, tag := range []string{"c", "d"} {
		if reply := appended(tag); !strings.HasPrefix(reply, tag+" OK") {
			t.Errorf("the server replied %q once the bound admitted it", reply)
		}
	}
}

func TestParsingStopsAtItsLimits(t *testing.T) {
	header := strings.Repeat("X: y\r\n", headerBytes)
	fields, afterHeader, whole := splitHeader([]byte(header + "\r\nbody"))
	if whole || len(fields) != 43690 || string(afterHeader) != "\r\nbody" {
		t.Errorf("splitHeader returned %d fields and %d bytes after them", len(fields), len(afterHeader))
	}
	parts := parseEntity([]byte("Content-Type: multipart/mixed; boundary=b\r\n\r\n"+strings.Repeat("--b\r\n\r\npart\r\n", 2*entityCount)+"--b--\r\n"), "text/plain").children
	if len(parts) != 999 {
		t.Errorf("parseEntity read %d parts", len(parts))
	}
}
