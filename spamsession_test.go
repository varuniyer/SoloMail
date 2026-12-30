package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	pbkdf2passwords "PBKDF2-passwords"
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
	data, filter, address, encryption, _, _ := startFiltered(t)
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
	filter.stateMutex.Lock()
	for number := range minimumTrained {
		filter.count(tokenize([]byte(spamLike(number)), serverName), "spam", true)
		filter.count(tokenize([]byte(hamLike(number)), serverName), "ham", true)
	}
	filter.stateMutex.Unlock()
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

func TestSpamFilterLearnsFromIMAPAndFilesDeliveries(t *testing.T) {
	data, filter, address, encryption, imapAddress, imapEncryption := startFiltered(t)
	inbox, junk := mailboxNamed(t, data, "INBOX"), mailboxNamed(t, data, "Junk")
	requireUnits := func(spam, ham uint64) {
		t.Helper()
		filter.stateMutex.Lock()
		defer filter.stateMutex.Unlock()
		if filter.state.Spam != spam || filter.state.Ham != ham {
			t.Errorf("the filter holds %d units of spam and %d of ham in place of %d and %d", filter.state.Spam, filter.state.Ham, spam, ham)
		}
	}

	// One message less than the minimum of spam and of ham leaves the filter without a verdict: the
	// spam by a move to Junk, and the ham by a move out of Junk. An APPEND leaves the training as it is.
	client := loggedIn(t, imapAddress, imapEncryption)
	for number := 1; number < minimumTrained; number++ {
		client.appendMessage("Archive", "", spamLike(number))
		client.appendMessage("Junk", "", hamLike(number))
	}
	requireUnits(0, 0)
	client.sendAndRequireOK("SELECT Archive")
	client.sendAndRequireOK("MOVE 1:* Junk")
	requireUnits(2*minimumTrained-2, 0)
	client.sendAndRequireOK("SELECT Junk")
	client.sendAndRequireOK(fmt.Sprintf("MOVE 1:%d INBOX", minimumTrained-1))
	requireUnits(2*minimumTrained-2, 2*minimumTrained-2)
	for number, message := range []string{spamLike(2000), hamLike(2000), hamLike(2001)} {
		if verdict := verdictOf(t, address, encryption, message, inbox, uint32(minimumTrained+number)); verdict != "Solomail-Spam-Filter: untrained" {
			t.Errorf("the filter's field below the minimum is %q", verdict)
		}
	}

	// A copy to Junk trains as a move does, and the two newest messages, which the user reads in
	// the INBOX, count as one message of ham. A second read and a read in another mailbox leave the counts as they are.
	client.sendAndRequireOK("SELECT INBOX")
	client.sendAndRequireOK(fmt.Sprintf("COPY %d Junk", minimumTrained))
	requireUnits(2*minimumTrained, 2*minimumTrained-2)
	client.sendAndRequireOK(fmt.Sprintf("FETCH %d BODY[]", minimumTrained+1))
	requireUnits(2*minimumTrained, 2*minimumTrained-1)
	client.sendAndRequireOK(fmt.Sprintf("STORE %d:* +FLAGS (\\Seen)", minimumTrained+1))
	requireUnits(2*minimumTrained, 2*minimumTrained)
	client.sendAndRequireOK(fmt.Sprintf("STORE %d:* FLAGS (\\Seen \\Flagged)", minimumTrained+1))
	client.sendAndRequireOK(fmt.Sprintf("FETCH %d BODY[]", minimumTrained+1))
	client.sendAndRequireOK("SELECT Junk")
	client.sendAndRequireOK("FETCH 1 BODY[]")
	requireUnits(2*minimumTrained, 2*minimumTrained)

	// The trained filter files a message like the spam in Junk and one like the ham in the INBOX,
	// each under its score.
	var score float64
	verdict := verdictOf(t, address, encryption, spamLike(3000), junk, uint32(2*minimumTrained))
	if _, err := fmt.Sscanf(verdict, "Solomail-Spam-Filter: spam score=%f", &score); err != nil || score < spamCutoff {
		t.Errorf("the filter's field for a message like the spam is %q", verdict)
	}
	verdict = verdictOf(t, address, encryption, hamLike(3000), inbox, uint32(minimumTrained+3))
	if _, err := fmt.Sscanf(verdict, "Solomail-Spam-Filter: ham score=%f", &score); err != nil || score > hamCutoff {
		t.Errorf("the filter's field for a message like the ham is %q", verdict)
	}
	// The filter's own verdict leaves the counts as they are.
	requireUnits(2*minimumTrained, 2*minimumTrained)

	// A message that the user reads and then moves to Junk ends as spam alone, and a second
	// move of it to Junk changes nothing. The message is the INBOX's newest.
	client.sendAndRequireOK("SELECT INBOX")
	client.sendAndRequireOK("FETCH * BODY[]")
	requireUnits(2*minimumTrained, 2*minimumTrained+1)
	client.sendAndRequireOK("MOVE * Junk")
	requireUnits(2*minimumTrained+2, 2*minimumTrained)
	client.sendAndRequireOK("SELECT Junk")
	client.sendAndRequireOK("COPY * INBOX")
	requireUnits(2*minimumTrained, 2*minimumTrained+2)
	client.sendAndRequireOK("MOVE * Junk")
	client.sendAndRequireOK("COPY * Junk")
	requireUnits(2*minimumTrained+2, 2*minimumTrained)

	// A move out of Junk trains the message as ham in place of spam, and a move to Trash leaves
	// each message as it is trained, as an expunge does.
	client.sendAndRequireOK("MOVE 1 Archive")
	requireUnits(2*minimumTrained, 2*minimumTrained+2)
	client.sendAndRequireOK("MOVE 1 Trash")
	client.sendAndRequireOK("STORE 1 +FLAGS (\\Deleted)")
	client.sendAndRequireOK("EXPUNGE")
	requireUnits(2*minimumTrained, 2*minimumTrained+2)

	// The $Junk keyword trains as a move to Junk does and the $NotJunk keyword as a move out of
	// it, once for each message, in any mailbox and whatever the letters' case.
	client.sendAndRequireOK("SELECT Archive")
	client.sendAndRequireOK("STORE 1 +FLAGS ($junk)")
	requireUnits(2*minimumTrained+2, 2*minimumTrained)
	client.sendAndRequireOK("STORE 1 +FLAGS ($Junk $NotJunk)")
	client.sendAndRequireOK("STORE 1 FLAGS ($Junk \\Seen)")
	requireUnits(2*minimumTrained+2, 2*minimumTrained)
	client.sendAndRequireOK("STORE 1 FLAGS ($NotJunk)")
	requireUnits(2*minimumTrained, 2*minimumTrained+2)
	client.sendAndRequireOK("STORE 1 -FLAGS ($NotJunk)")
	client.sendAndRequireOK("STORE 1 +FLAGS ($NOTJUNK)")
	requireUnits(2*minimumTrained, 2*minimumTrained+2)

	// A new process holds the training of this one.
	if reopened := openSpamFilter(filter.path, serverName); !reflect.DeepEqual(reopened.state, filter.state) || len(reopened.state.Messages) != 2*minimumTrained+2 {
		t.Errorf("a new process reads %d trained messages and %d units of spam", len(reopened.state.Messages), reopened.state.Spam)
	}
}

// The sender's domain publishes a DMARC policy of "none", so its mail reaches the filter with
// either result, and the filter learns the two results of one From domain apart.
func TestSpamFilterLearnsTheAuthenticationOfAFromDomain(t *testing.T) {
	filter := openSpamFilter(t.TempDir()+"/"+spamFilterName, serverName)
	message := func(number int, dmarc string) []string {
		return tokenize(fmt.Appendf(nil, "Authentication-Results: %s; spf=%s smtp.mailfrom=bank.example; dkim=none; dmarc=%s header.from=bank.example\r\nFrom: Bank <service@bank.example>\r\n"+
			"Subject: your statement\r\n\r\nYour statement number%d is ready.\r\n", serverName, dmarc, dmarc, number), serverName)
	}
	for number := range minimumTrained {
		filter.count(message(number, "pass"), "ham", true)
		filter.count(message(number, "fail"), "spam", true)
	}
	passing, _ := filter.score(message(1000, "pass"))
	failing, trained := filter.score(message(1000, "fail"))
	if !trained || passing > hamCutoff || failing < spamCutoff {
		t.Errorf("the same text scores %v under dmarc=pass and %v under dmarc=fail", passing, failing)
	}
	// Without the server's field, the tokens of the two messages are the same, and the score is undecided.
	if unauthenticated, _ := filter.score(tokenize([]byte("From: Bank <service@bank.example>\r\nSubject: your statement\r\n\r\nYour statement number1000 is ready.\r\n"), serverName)); unauthenticated != 0.5 {
		t.Errorf("the text without authentication results scores %v", unauthenticated)
	}
}

// startFiltered serves a new data directory over SMTP for me@example.org and over IMAP for the
// test's user, with one spam filter, as start and startIMAP serve their directories. It returns
// the store, the filter, and each listener's address before its client's TLS settings.
func startFiltered(t *testing.T) (*store, *spamFilter, string, *tls.Config, string, *tls.Config) {
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	filter := openSpamFilter(filepath.Join(data.directory, spamFilterName), serverName)
	certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
	encryption := &tls.Config{Certificates: []tls.Certificate{certificate}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	imapListener, err := tls.Listen("tcp", "127.0.0.1:0", encryption)
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := pbkdf2passwords.DollarFirst.Hash(testPassword, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	account, err := accountOf(testUser, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	go (&server{largeMessages: newLargeMessages(2), hostname: serverName, messageBytes: messageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout, encryption: encryption,
		newSession: (&backend{hostname: serverName, store: data, recipients: map[string]bool{"me@example.org": true}, resolver: fakeResolver{}, filter: filter}).newSession}).serve(listener)
	go (&imapServer{largeMessages: newLargeMessages(2), account: &account, store: data, filter: filter, messageBytes: messageBytes, timeout: timeout, idleTimeout: imapIdleTimeout,
		messageTimeout: messageTimeout, loginPause: imapLoginPause}).serve(imapListener)
	t.Cleanup(func() {
		listener.Close()
		imapListener.Close()
	})
	clientEncryption := &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
	return data, filter, listener.Addr().String(), clientEncryption, imapListener.Addr().String(), clientEncryption
}
