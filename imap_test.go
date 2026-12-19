package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	imapIdleTimeout = 3 * time.Second
	imapLoginPause  = 100 * time.Millisecond
	imapConnections = 20
)

// startIMAP serves IMAP on a loopback port for the test's user. It returns the
// server, the listener's address, and a client's TLS settings that trust the certificate alone.
func startIMAP(t *testing.T) (*imapServer, string, *tls.Config) {
	passwordHash, err := hashPassword(testPassword, 1)
	if err != nil {
		t.Fatal(err)
	}
	account, err := accountOf(testUser, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	serving := &imapServer{account: &account, timeout: timeout, idleTimeout: imapIdleTimeout,
		messageTimeout: messageTimeout, loginPause: imapLoginPause, connections: make(chan struct{}, imapConnections)}
	go serving.serve(listener)
	t.Cleanup(func() { listener.Close() })
	return serving, listener.Addr().String(), &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
}

// An imapLines is a connection on which the test writes each line of IMAP itself.
type imapLines struct {
	t       *testing.T
	socket  net.Conn
	reader  *bufio.Reader
	lastTag int
}

// dialIMAP fails the test unless the server greets with its capabilities.
func dialIMAP(t *testing.T, address string, encryption *tls.Config) *imapLines {
	t.Helper()
	socket, err := tls.Dial("tcp", address, encryption)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	lines := &imapLines{t: t, socket: socket, reader: bufio.NewReader(socket)}
	if greeting := lines.response(); !strings.HasPrefix(greeting, "* OK [CAPABILITY IMAP4rev1 ") {
		t.Fatalf("the server greeted with %q", greeting)
	}
	return lines
}

// loggedIn returns a connection after the login of the test's user.
func loggedIn(t *testing.T, address string, encryption *tls.Config) *imapLines {
	t.Helper()
	lines := dialIMAP(t, address, encryption)
	lines.succeed(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	return lines
}

// response reads one response without its CRLF. A literal stays in it with its count and its bytes.
func (l *imapLines) response() string {
	l.t.Helper()
	l.socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	response := ""
	for {
		line, err := l.reader.ReadString('\n')
		if err != nil {
			l.t.Fatalf("the read after %q failed: %v", response, err)
		}
		response += strings.TrimSuffix(line, "\r\n")
		opening := strings.LastIndex(response, "{")
		size, err := strconv.Atoi(strings.TrimSuffix(response[opening+1:], "}"))
		if opening < 0 || !strings.HasSuffix(response, "}") || err != nil {
			return response
		}
		literal := make([]byte, size)
		if _, err := io.ReadFull(l.reader, literal); err != nil {
			l.t.Fatal(err)
		}
		response += "\r\n" + string(literal)
	}
}

// command sends the text under a new tag and returns the responses up to the tagged one, which
// comes last without its tag.
func (l *imapLines) command(text string) []string {
	l.t.Helper()
	l.lastTag++
	tag := "t" + strconv.Itoa(l.lastTag)
	if _, err := io.WriteString(l.socket, tag+" "+text+"\r\n"); err != nil {
		l.t.Fatal(err)
	}
	var responses []string
	for {
		response := l.response()
		if answer, tagged := strings.CutPrefix(response, tag+" "); tagged {
			return append(responses, answer)
		}
		responses = append(responses, response)
	}
}

// succeed sends the command, which the server must answer with OK, and returns the untagged responses.
func (l *imapLines) succeed(text string) []string {
	l.t.Helper()
	return l.answered(text, "OK")
}

// answered sends the command, whose tagged response must begin with the status, and returns the
// responses before it.
func (l *imapLines) answered(text, status string) []string {
	l.t.Helper()
	responses := l.command(text)
	if answer := responses[len(responses)-1]; !strings.HasPrefix(answer, status+" ") {
		l.t.Fatalf("%q got %q after %q", text, answer, responses[:len(responses)-1])
	}
	return responses[:len(responses)-1]
}

// expect fails the test unless the responses are the expected ones.
func expect(t *testing.T, responses []string, expected ...string) {
	t.Helper()
	if fmt.Sprintf("%q", responses) != fmt.Sprintf("%q", expected) {
		t.Errorf("the server sent\n%q\nin place of\n%q", responses, expected)
	}
}

// send writes the text to the socket as given.
func (l *imapLines) send(text string) {
	l.t.Helper()
	if _, err := io.WriteString(l.socket, text); err != nil {
		l.t.Fatal(err)
	}
}

// ended fails the test unless the server's next response begins with "* BYE" and ends the connection.
func (l *imapLines) ended() {
	l.t.Helper()
	if response := l.response(); !strings.HasPrefix(response, "* BYE ") {
		l.t.Errorf("the server sent %q on a connection that it had to end", response)
	}
	l.socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	if line, err := l.reader.ReadString('\n'); err != io.EOF {
		l.t.Errorf("the server sent %q, %v after its BYE", line, err)
	}
}

func TestIMAPServerNamesItsCapabilities(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	expect(t, lines.succeed("CAPABILITY"), "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ ID ENABLE")
	expect(t, lines.succeed(`ID ("name" "a test")`), `* ID ("name" "imaild")`)
	expect(t, lines.succeed("ID NIL"), `* ID ("name" "imaild")`)
	expect(t, lines.succeed("NOOP"))
	lines.answered("UNKNOWN", "BAD")
	lines.answered("SELECT INBOX", "BAD")
	lines.answered(`LIST "" "*"`, "BAD")
	lines.send("\r\n")
	if response := lines.response(); !strings.HasPrefix(response, "* BAD ") {
		t.Errorf("an empty line got %q", response)
	}
	lines.succeed(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	expect(t, lines.succeed("ENABLE UTF8=ACCEPT"), "* ENABLED")
	expect(t, lines.command("LOGOUT"), "* BYE The server closes the connection.", "OK The session has ended.")
	if line, err := lines.reader.ReadString('\n'); err != io.EOF {
		t.Errorf("the server sent %q, %v after LOGOUT", line, err)
	}
}

func TestIMAPLoginTakesTheAccountAlone(t *testing.T) {
	_, address, encryption := startIMAP(t)
	plain := func(identity, user, password string) string {
		return base64.StdEncoding.EncodeToString([]byte(identity + "\x00" + user + "\x00" + password))
	}
	for _, login := range []string{
		"LOGIN " + testUser + ` "` + testPassword + `"`,
		fmt.Sprintf("LOGIN {%d+}\r\n%s {%d+}\r\n%s", len(testUser), testUser, len(testPassword), testPassword),
		"AUTHENTICATE PLAIN " + plain("", testUser, testPassword),
		"AUTHENTICATE plain " + plain(testUser, testUser, testPassword),
	} {
		lines := dialIMAP(t, address, encryption)
		lines.answered("ENABLE UTF8=ACCEPT", "BAD")
		lines.succeed(login)
		lines.succeed("ENABLE UTF8=ACCEPT")
		lines.answered(login, "BAD")
	}
	// A literal without the plus sign and a response to AUTHENTICATE each wait for the server's line.
	lines := dialIMAP(t, address, encryption)
	lines.send(fmt.Sprintf("s1 LOGIN %s {%d}\r\n", testUser, len(testPassword)))
	if response := lines.response(); !strings.HasPrefix(response, "+ ") {
		t.Fatalf("the literal got %q", response)
	}
	lines.send(testPassword + "\r\n")
	if response := lines.response(); !strings.HasPrefix(response, "s1 OK [CAPABILITY IMAP4rev1 ") {
		t.Errorf("the login got %q", response)
	}
	lines = dialIMAP(t, address, encryption)
	lines.send("s1 AUTHENTICATE PLAIN\r\n")
	if response := lines.response(); response != "+ " {
		t.Fatalf("AUTHENTICATE got %q", response)
	}
	lines.send(plain("", testUser, testPassword) + "\r\n")
	if response := lines.response(); !strings.HasPrefix(response, "s1 OK ") {
		t.Errorf("the login got %q", response)
	}
	for _, refused := range []struct{ login, status string }{
		{"LOGIN " + testUser + " wrong", "NO"},
		{"LOGIN other " + `"` + testPassword + `"`, "NO"},
		{"LOGIN " + testUser, "BAD"},
		{"AUTHENTICATE PLAIN " + plain("", testUser, "wrong"), "NO"},
		{"AUTHENTICATE PLAIN " + plain("other", testUser, testPassword), "BAD"},
		{"AUTHENTICATE PLAIN " + base64.StdEncoding.EncodeToString([]byte(testUser)), "BAD"},
		{"AUTHENTICATE PLAIN !", "BAD"},
		{"AUTHENTICATE PLAIN =", "BAD"},
		{"AUTHENTICATE LOGIN", "NO"},
		{"AUTHENTICATE PLAIN\r\n*", "BAD"},
	} {
		lines := dialIMAP(t, address, encryption)
		responses := lines.command(refused.login)
		if strings.Contains(refused.login, "\r\n") {
			responses = responses[1:]
		}
		if len(responses) != 1 || !strings.HasPrefix(responses[0], refused.status+" ") {
			t.Errorf("%q got %q", refused.login, responses)
		}
		lines.answered("ENABLE UTF8=ACCEPT", "BAD")
	}
}

func TestIMAPFailedLoginsWaitAndEndTheConnection(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	for attempt := range loginAttempts {
		sent := time.Now()
		responses := lines.command("LOGIN " + testUser + " wrong")
		if waited := time.Since(sent); waited < imapLoginPause {
			t.Errorf("the failed login got its answer after %v", waited)
		}
		expect(t, responses, "NO [AUTHENTICATIONFAILED] The login failed.")
		if attempt < loginAttempts-1 {
			lines.succeed("NOOP")
		}
	}
	lines.ended()
}

func TestIMAPConnectionEndsAfterTooManyCommandsWithoutLogin(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	for range loginCommands {
		lines.succeed("NOOP")
	}
	lines.send("t NOOP\r\n")
	lines.ended()
	lines = loggedIn(t, address, encryption)
	for range loginCommands + 1 {
		lines.succeed("NOOP")
	}
}

func TestIMAPLineMustBeShortAndEndWithCRLF(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	lines.succeed("NOOP" + strings.Repeat(" ", commandBytes-len("t1 NOOP\r\n")))
	lines.send("t2 NOOP" + strings.Repeat(" ", commandBytes-len("t2 NOOP\r\n")+1) + "\r\n")
	lines.ended()
	for _, line := range []string{"t NOOP\n", "t NO\rOP\r\n", "t NOOP\x00\r\n", "t NOOP\r\r\n"} {
		lines := dialIMAP(t, address, encryption)
		lines.send(line + "t NOOP\r\n")
		lines.ended()
	}
}

func TestIMAPServerSpeaksWithItsConnectionLimitOfClients(t *testing.T) {
	_, address, encryption := startIMAP(t)
	var connected []*imapLines
	for range imapConnections {
		connected = append(connected, dialIMAP(t, address, encryption))
	}
	socket, err := tls.Dial("tcp", address, encryption)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	(&imapLines{t: t, socket: socket, reader: bufio.NewReader(socket)}).ended()
	connected[0].command("LOGOUT")
	// The server frees the place after it has closed the connection.
	connected[0].reader.ReadString('\n')
	deadline := time.Now().Add(5 * time.Second)
	for {
		socket, err := tls.Dial("tcp", address, encryption)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		greeting, _ := bufio.NewReader(socket).ReadString('\n')
		if strings.HasPrefix(greeting, "* OK ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server greeted with %q after a client had left", greeting)
		}
	}
}

func TestIMAPConnectionEndsAfterItsIdleTime(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	connected := time.Now()
	lines.ended()
	if waited := time.Since(connected); waited < timeout || waited > imapIdleTimeout {
		t.Errorf("the connection without a login ended after %v", waited)
	}
	lines = loggedIn(t, address, encryption)
	connected = time.Now()
	lines.ended()
	if waited := time.Since(connected); waited < imapIdleTimeout {
		t.Errorf("the connection with a login ended after %v", waited)
	}
	// A literal that stops arriving ends the connection as well.
	lines = loggedIn(t, address, encryption)
	lines.send("t APPEND INBOX {10+}\r\nabc")
	if line, err := lines.reader.ReadString('\n'); err != io.EOF {
		t.Errorf("the server sent %q, %v for a literal that stopped", line, err)
	}
}
