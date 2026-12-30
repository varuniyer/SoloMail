package main

import (
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sendLineExpectingCode sends the line and returns the text of the one reply, which must carry the code.
func sendLineExpectingCode(t *testing.T, text *textproto.Conn, line string, code int) string {
	t.Helper()
	if err := text.PrintfLine("%s", line); err != nil {
		t.Fatal(err)
	}
	_, message, err := text.ReadResponse(code)
	if err != nil {
		t.Fatalf("%q got %v in place of %d", line, err, code)
	}
	return message
}

// plainText returns a text connection to the listener after its greeting.
func plainText(t *testing.T, address string) *textproto.Conn {
	text, err := textproto.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { text.Close() })
	if _, _, err := text.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	return text
}

// encryptedText returns a text connection that STARTTLS has encrypted under the settings and
// that gave the HELO name client.example.
func encryptedText(t *testing.T, address string, encryption *tls.Config) *textproto.Conn {
	dialed, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialed.Close() })
	text := textproto.NewConn(dialed)
	if _, _, err := text.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	sendLineExpectingCode(t, text, "STARTTLS", 220)
	text = textproto.NewConn(tls.Client(dialed, encryption))
	sendLineExpectingCode(t, text, "EHLO client.example", 250)
	return text
}

// closed fails the test unless the server has ended the connection without another reply.
func closed(t *testing.T, text *textproto.Conn) {
	t.Helper()
	if line, err := text.ReadLine(); err == nil {
		t.Errorf("the server answered %q on a connection that it had to end", line)
	}
}

func TestOnlyCRLFDotCRLFEndsAMessage(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	text := encryptedText(t, address, encryption)
	sendLineExpectingCode(t, text, "MAIL FROM:<sender@example.com>", 250)
	sendLineExpectingCode(t, text, "RCPT TO:<me@example.org>", 250)
	sendLineExpectingCode(t, text, "DATA", 354)
	header := "From: someone@example.com\r\nSubject: line ends\r\n\r\n"
	// Each line of the first list is a line as the client writes it, and the line of the second
	// list at the same place is what the mailbox must hold for it.
	sent := []string{"a\n.\nMAIL FROM:<forged@example.com>\r\n", "b\r.\rc\n.\r\n", "..d\r\n", ".\r\r\n", ".e\n.\r\n", "\r.\r\n"}
	stored := []string{"a\n.\nMAIL FROM:<forged@example.com>\r\n", "b\r.\rc\n.\r\n", ".d\r\n", "\r\r\n", "e\n.\r\n", "\r.\r\n"}
	if _, err := text.W.WriteString(header + strings.Join(sent, "") + ".\r\nNOOP\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := text.W.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, reply := range []string{"2.0.0 The disk holds the message.", "2.0.0 The server did nothing."} {
		if _, message, err := text.ReadResponse(250); err != nil || message != reply {
			t.Errorf("the server answered %q, %v in place of %q", message, err, reply)
		}
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Fatalf("the mailbox holds the UIDs %v", uids)
	}
	prepended(t, opened, 1, header+strings.Join(stored, ""))
}

func TestCommandAfterSTARTTLSInOnePacketGetsNoReply(t *testing.T) {
	address, _, _ := start(t, fakeResolver{})
	text := plainText(t, address)
	sendLineExpectingCode(t, text, "EHLO client.example", 250)
	if _, err := text.W.WriteString("STARTTLS\r\nEHLO injected.example\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := text.W.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := text.ReadResponse(503); err != nil {
		t.Errorf("STARTTLS with a command after it got %v", err)
	}
	closed(t, text)
}

// A line that arrives in pieces holds back the flush, and the replies that fill the write buffer go out after it.
func TestRepliesToPipelinedCommandsOutliveTheLastFlushsTimeout(t *testing.T) {
	address, _, _ := startWithTimeouts(t, fakeResolver{}, shortTimeout, messageTimeout)
	text := plainText(t, address)
	const greetings = 40
	// The two pauses together pass the server's timeout, and each one alone stays within it.
	for _, piece := range []string{"NOOP\r\nNOO", "P\r\n" + strings.Repeat("EHLO client.example\r\n", greetings)} {
		time.Sleep(shortTimeout * 3 / 5)
		if _, err := text.W.WriteString(piece); err != nil {
			t.Fatal(err)
		}
		if err := text.W.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	for index := range 2 + greetings {
		if _, _, err := text.ReadResponse(250); err != nil {
			t.Fatalf("reply %d of %d failed: %v", index+1, 2+greetings, err)
		}
	}
}

func TestCommandLineMustBeShortAndEndWithCRLF(t *testing.T) {
	address, _, _ := start(t, fakeResolver{})
	text := plainText(t, address)
	sendLineExpectingCode(t, text, "NOOP "+strings.Repeat("a", lineBytes-len("NOOP \r\n")), 250)
	sendLineExpectingCode(t, text, "NOOP "+strings.Repeat("a", lineBytes-len("NOOP \r\n")+1), 500)
	closed(t, text)
	for _, line := range []string{"NOOP\n", "NO\rOP\r\n", "NOOP\x00\r\n", "NOOP\r\r\n"} {
		text := plainText(t, address)
		if _, err := text.W.WriteString(line + "NOOP\r\n"); err != nil {
			t.Fatal(err)
		}
		if err := text.W.Flush(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := text.ReadResponse(500); err != nil {
			t.Errorf("the line %q got %v", line, err)
		}
		closed(t, text)
	}
}

func TestConnectionEndsAfterTooManyCommands(t *testing.T) {
	address, _, encryption := start(t, fakeResolver{})
	text := encryptedText(t, address, encryption)
	// STARTTLS and the EHLO after it are the connection's first two commands.
	for range commandsBetweenMessages + recipientLimit - 2 {
		sendLineExpectingCode(t, text, "NOOP", 250)
	}
	sendLineExpectingCode(t, text, "NOOP", 421)
	closed(t, text)

	text = encryptedText(t, address, encryption)
	for range 3 {
		for range commandsBetweenMessages + recipientLimit - 5 {
			sendLineExpectingCode(t, text, "NOOP", 250)
		}
		sendLineExpectingCode(t, text, "MAIL FROM:<sender@example.com>", 250)
		sendLineExpectingCode(t, text, "RCPT TO:<me@example.org>", 250)
		sendLineExpectingCode(t, text, "DATA", 354)
		sendLineExpectingCode(t, text, "From: someone@example.com\r\n\r\n.", 250)
		sendLineExpectingCode(t, text, "NOOP", 250)
		sendLineExpectingCode(t, text, "NOOP", 250)
	}
}

func TestServerSpeaksWithItsConnectionsAtATime(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go (&server{hostname: serverName, timeout: timeout, connections: make(chan struct{}, 2)}).serve(listener)
	address := listener.Addr().String()
	// requireRefusal fails the test unless a further client gets the 421 reply in place of the greeting.
	requireRefusal := func() {
		t.Helper()
		refused, err := textproto.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer refused.Close()
		if _, text, err := refused.ReadResponse(421); err != nil || !strings.HasPrefix(text, "4.3.2 ") {
			t.Errorf("a client past the bound got %q, %v", text, err)
		}
		closed(t, refused)
	}
	first, second := plainText(t, address), plainText(t, address)
	requireRefusal()
	sendLineExpectingCode(t, first, "QUIT", 221)
	closed(t, first)
	third := plainText(t, address)
	requireRefusal()
	sendLineExpectingCode(t, second, "NOOP", 250)
	sendLineExpectingCode(t, third, "NOOP", 250)
}

func TestSlowMessageEndsTheConnection(t *testing.T) {
	address, data, encryption := startWithTimeouts(t, fakeResolver{}, shortTimeout, shortMessageTimeout)
	text := encryptedText(t, address, encryption)
	sendLineExpectingCode(t, text, "MAIL FROM:<sender@example.com>", 250)
	sendLineExpectingCode(t, text, "RCPT TO:<me@example.org>", 250)
	sendLineExpectingCode(t, text, "DATA", 354)
	began := time.Now()
	// Each write comes inside the timeout of one command, and the writes together outlast the message timeout.
	go func() {
		for range 3 * shortMessageTimeout / (shortTimeout / 4) {
			text.W.WriteString("a")
			text.W.Flush()
			time.Sleep(shortTimeout / 4)
		}
	}()
	if _, _, err := text.ReadResponse(421); err != nil {
		t.Errorf("the slow message got %v", err)
	}
	if waited := time.Since(began); waited < shortMessageTimeout || waited > 2*shortMessageTimeout {
		t.Errorf("the server waited %v for the message", waited)
	}
	if uids := storedUIDs(t, mailboxNamed(t, data, "INBOX")); len(uids) != 0 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestMailAndRcptSyntax(t *testing.T) {
	address, _, encryption := start(t, fakeResolver{})
	text := encryptedText(t, address, encryption)
	for _, command := range []struct {
		line string
		code int
	}{
		{"RCPT TO:<me@example.org>", 503},
		{"DATA", 503},
		{"MAIL FROM:<sender@example.com> SIZE=" + strconv.Itoa(messageBytes+1), 552},
		{"MAIL FROM:<sender@example.com> SMTPUTF8", 555},
		{"MAIL FROM:<sender@example.com> AUTH=<>", 555},
		{"MAIL FROM:<sender@example.com> SIZE=large", 555},
		{"MAIL FROM: <sender@example.com>", 501},
		{"MAIL FROM:sender@example.com", 501},
		{"MAIL FROM:<sender@example.com", 501},
		{"MAIL FROM:<sender@example.com>SIZE=1", 501},
		{"MAIL FROM:<a sender@example.com>", 501},
		{"MAIL FROM:<sender>", 501},
		{"MAIL FROM:<sénder@example.com>", 501},
		{"MAIL TO:<sender@example.com>", 501},
		{"mail from:<> size=" + strconv.Itoa(messageBytes) + " body=8bitmime", 250},
		{"MAIL FROM:<sender@example.com>", 503},
		{"RCPT TO:<me@example.org> NOTIFY=NEVER", 501},
		{"RCPT TO:<me>", 501},
		{"RCPT TO:<>", 501},
		{"RCPT FROM:<me@example.org>", 501},
		{"DATA", 503},
		{"rcpt to:<ME@example.org>", 250},
		{"DATA now", 503},
		{"RSET", 250},
		{"DATA", 503},
		{"VRFY me@example.org", 252},
		{"EXPN list", 500},
		{"STARTTLS", 503},
		{"AUTH PLAIN AG1lAGEgcGFzc3dvcmQgb2YgdGhlIHRlc3Q=", 502},
		{"EHLO", 501},
		{"HELO client.example", 250},
		{"QUIT", 221},
	} {
		sendLineExpectingCode(t, text, command.line, command.code)
	}
	closed(t, text)
}

func TestPipelinedCommandsGetTheirRepliesInOrder(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	text := encryptedText(t, address, encryption)
	if extensions := sendLineExpectingCode(t, text, "EHLO client.example", 250); !strings.Contains(extensions+"\n", "\nPIPELINING\n") {
		t.Errorf("the server offers %q", extensions)
	}
	message := "From: someone@example.com\r\nSubject: pipelined\r\n\r\n"
	if _, err := text.W.WriteString("MAIL FROM:<sender@example.com>\r\nRCPT TO:<me@example.org>\r\nRCPT TO:<other@example.org>\r\nDATA\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := text.W.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{250, 250, 550, 354} {
		if _, _, err := text.ReadResponse(code); err != nil {
			t.Errorf("a pipelined command got %v in place of %d", err, code)
		}
	}
	sendLineExpectingCode(t, text, message+".\r\nRSET\r\nNOOP\r\nQUIT", 250)
	for _, code := range []int{250, 250, 221} {
		if _, _, err := text.ReadResponse(code); err != nil {
			t.Errorf("a pipelined command got %v in place of %d", err, code)
		}
	}
	prepended(t, opened, 1, message)
}

func TestAuthTakesItsResponseOnALineOfItsOwn(t *testing.T) {
	startedServers := startSubmission(t)
	login := base64.StdEncoding.EncodeToString([]byte("\x00" + testUser + "\x00" + testPassword))
	for _, attempt := range []struct {
		lines []string
		codes []int
	}{
		{[]string{"AUTH PLAIN", login, "MAIL FROM:<me@example.org>", "AUTH PLAIN " + login}, []int{334, 235, 250, 503}},
		{[]string{"AUTH PLAIN", "*", "AUTH PLAIN", "=", "AUTH PLAIN =", "AUTH PLAIN " + login[:len(login)-3], "MAIL FROM:<me@example.org>"}, []int{334, 501, 334, 501, 501, 501, 530}},
		{[]string{"AUTH LOGIN", "AUTH", "auth plain " + login, "AUTH PLAIN " + login}, []int{504, 504, 235, 503}},
		{[]string{"MAIL FROM:<me@example.org> AUTH=<>", "AUTH PLAIN " + login, "MAIL FROM:<me@example.org> AUTH=me@example.org BODY=7BIT"}, []int{530, 235, 250}},
	} {
		dialed, err := tls.Dial("tcp", startedServers.address, startedServers.encryption)
		if err != nil {
			t.Fatal(err)
		}
		defer dialed.Close()
		text := textproto.NewConn(dialed)
		if _, _, err := text.ReadResponse(220); err != nil {
			t.Fatal(err)
		}
		if extensions := sendLineExpectingCode(t, text, "EHLO client.example", 250); !strings.Contains(extensions+"\n", "\nAUTH PLAIN\n") {
			t.Errorf("the listener offers %q", extensions)
		}
		for index, line := range attempt.lines {
			sendLineExpectingCode(t, text, line, attempt.codes[index])
		}
	}
}

func TestSubmissionRefusesABareLineBreak(t *testing.T) {
	startedServers := startSubmission(t)
	dialed, err := tls.Dial("tcp", startedServers.address, startedServers.encryption)
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	text := textproto.NewConn(dialed)
	if _, _, err := text.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	sendLineExpectingCode(t, text, "EHLO client.example", 250)
	sendLineExpectingCode(t, text, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00"+testUser+"\x00"+testPassword)), 235)
	for body, code := range map[string]int{
		"A line of text.\r\n":                     250,
		"A line\nof text.\r\n":                    550,
		"A line\rof text.\r\n":                    550,
		"A line of text.\r\r\n":                   550,
		"A line of text.\n.\nRCPT TO:<a@b.c>\r\n": 550,
	} {
		sendLineExpectingCode(t, text, "MAIL FROM:<me@example.org>", 250)
		sendLineExpectingCode(t, text, "RCPT TO:<someone@example.com>", 250)
		sendLineExpectingCode(t, text, "DATA", 354)
		sendLineExpectingCode(t, text, "From: me@example.org\r\n\r\n"+body+".", code)
	}
	if names := fileNames(t, startedServers.queue.directory); len(names) != 2 {
		t.Errorf("the queue holds %v", names)
	}
}
