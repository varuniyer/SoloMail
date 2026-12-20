package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// spamLike and hamLike return a message of spam's words and one of ham's. The number makes each
// message's content its own.
func spamLike(number int) string {
	return fmt.Sprintf("From: Seller <seller%d@shop.example>\r\nTo: me@example.org\r\nSubject: cheap pills offer\r\n\r\nBuy discount pills today, order%d ships free. Visit http://pills.shop.example/order now.\r\n", number, number)
}

func hamLike(number int) string {
	return fmt.Sprintf("From: Colleague <colleague%d@example.com>\r\nTo: me@example.org\r\nSubject: meeting agenda\r\n\r\nThe project review moves to Thursday, item%d is on the agenda. Minutes follow.\r\n", number, number)
}

// verdictOf sends the message over SMTP and returns the verdict field of the stored message with
// the UID, which must be the mailbox's newest.
func verdictOf(t *testing.T, address string, encryption *tls.Config, message string, stored *mailbox, uid uint32) string {
	t.Helper()
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@client.example", []string{"me@example.org"}, message); code != 250 {
		t.Fatalf("the server answered the message with %d", code)
	}
	if uids := storedUIDs(t, stored); len(uids) == 0 || uids[len(uids)-1] != uid {
		t.Fatalf("the mailbox holds the UIDs %v without a newest UID %d", uids, uid)
	}
	headers := prepended(t, stored, uid, message)
	return headers[len(headers)-1]
}

func TestSpamFilterFilesEachDeliveryUnderItsVerdict(t *testing.T) {
	data, filter, address, encryption := startFiltered(t)
	inbox := mailboxNamed(t, data, "INBOX")
	// An untrained filter leaves each message in the INBOX, and the one verdict field is the server's.
	if verdict := verdictOf(t, address, encryption, spamLike(0), inbox, 1); verdict != "Solomail-Spam-Filter: untrained" {
		t.Errorf("the untrained filter's field is %q", verdict)
	}
	forged := "solomail-spam-filter: ham score=0.0000\r\n" + spamLike(1)
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@client.example", []string{"me@example.org"}, forged); code != 250 {
		t.Fatalf("the server answered the message with %d", code)
	}
	if content, err := os.ReadFile(inbox.messagePath(2)); err != nil || strings.Count(strings.ToLower(string(content)), "solomail-spam-filter:") != 1 || !strings.Contains(string(content), "\r\nSolomail-Spam-Filter: untrained\r\nFrom: ") {
		t.Errorf("the message with a verdict field of its own is stored as %q, %v", content, err)
	}

	// The filter learns spam's words and ham's from the minimum of messages, so a message of
	// spam's words gets the verdict "spam", one of ham's "ham", and one of both "unsure".
	filter.mutex.Lock()
	for number := range minimumTrained {
		filter.count(tokenize([]byte(spamLike(number)), serverName), "spam", true)
		filter.count(tokenize([]byte(hamLike(number)), serverName), "ham", true)
	}
	filter.mutex.Unlock()
	var score float64
	verdict := verdictOf(t, address, encryption, spamLike(1000), mailboxNamed(t, data, "Junk"), 1)
	if _, err := fmt.Sscanf(verdict, "Solomail-Spam-Filter: spam score=%f", &score); err != nil || score < spamCutoff {
		t.Errorf("the filter's field for a message like the spam is %q", verdict)
	}
	verdict = verdictOf(t, address, encryption, hamLike(1000), inbox, 3)
	if _, err := fmt.Sscanf(verdict, "Solomail-Spam-Filter: ham score=%f", &score); err != nil || score > hamCutoff {
		t.Errorf("the filter's field for a message like the ham is %q", verdict)
	}
	_, body, _ := strings.Cut(hamLike(1001), "\r\n\r\n")
	verdict = verdictOf(t, address, encryption, spamLike(1001)+body, inbox, 4)
	if _, err := fmt.Sscanf(verdict, "Solomail-Spam-Filter: unsure score=%f", &score); err != nil || score <= hamCutoff || score >= spamCutoff {
		t.Errorf("the filter's field for a message like both is %q", verdict)
	}
}

// startFiltered serves a new data directory over SMTP for me@example.org with a spam filter, as
// start serves its directory. It returns the store, the filter, the listener's address, and a
// client's TLS settings.
func startFiltered(t *testing.T) (*store, *spamFilter, string, *tls.Config) {
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	filter := openSpamFilter(filepath.Join(data.directory, spamFilterName), serverName)
	certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go (&server{hostname: serverName, messageBytes: messageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout,
		encryption: &tls.Config{Certificates: []tls.Certificate{certificate}},
		newSession: (&backend{hostname: serverName, store: data, recipients: map[string]bool{"me@example.org": true}, resolver: fakeResolver{}, filter: filter}).newSession}).serve(listener)
	t.Cleanup(func() { listener.Close() })
	return data, filter, listener.Addr().String(), &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
}
