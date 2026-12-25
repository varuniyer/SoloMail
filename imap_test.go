package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	imapIdleTimeout      = 3 * time.Minute
	shortIMAPIdleTimeout = 3 * time.Second
	imapLoginPause       = 100 * time.Millisecond
	imapConnections      = 20
)

// startIMAP serves a new store over IMAP on a loopback port for the test's user. It returns the
// server, the listener's address, and a client's TLS settings that trust the certificate alone.
func startIMAP(t testing.TB) (*imapServer, string, *tls.Config) {
	return startIMAPWithTimeouts(t, timeout, imapIdleTimeout, messageTimeout)
}

// startIMAPWithTimeouts is startIMAP with the server's three timeouts.
func startIMAPWithTimeouts(t testing.TB, timeout, idleTimeout, messageTimeout time.Duration) (*imapServer, string, *tls.Config) {
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
	serving := &imapServer{largeMessages: newLargeMessages(2), account: &account, store: data, messageBytes: messageBytes, timeout: timeout, idleTimeout: idleTimeout,
		messageTimeout: messageTimeout, loginPause: imapLoginPause, connections: make(chan struct{}, imapConnections)}
	go serving.serve(listener)
	t.Cleanup(func() { listener.Close() })
	return serving, listener.Addr().String(), &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
}

// An imapLines is a connection on which the test writes each line of IMAP itself.
type imapLines struct {
	t       testing.TB
	socket  net.Conn
	reader  *bufio.Reader
	lastTag int
}

// dialIMAP fails the test unless the server greets with its capabilities.
func dialIMAP(t testing.TB, address string, encryption *tls.Config) *imapLines {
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
func loggedIn(t testing.TB, address string, encryption *tls.Config) *imapLines {
	t.Helper()
	lines := dialIMAP(t, address, encryption)
	lines.sendAndRequireOK(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	return lines
}

// response reads one response without its CRLF. A literal stays in it with its count and its bytes.
func (lines *imapLines) response() string {
	lines.t.Helper()
	lines.socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	response := ""
	for {
		line, err := lines.reader.ReadString('\n')
		if err != nil {
			lines.t.Fatalf("the read after %q failed: %v", response, err)
		}
		response += strings.TrimSuffix(line, "\r\n")
		opening := strings.LastIndex(response, "{")
		size, err := strconv.Atoi(strings.TrimSuffix(response[opening+1:], "}"))
		if opening < 0 || !strings.HasSuffix(response, "}") || err != nil {
			return response
		}
		literal := make([]byte, size)
		if _, err := io.ReadFull(lines.reader, literal); err != nil {
			lines.t.Fatal(err)
		}
		response += "\r\n" + string(literal)
	}
}

// command sends the text under a new tag and returns the responses up to the tagged one, which
// comes last without its tag.
func (lines *imapLines) command(text string) []string {
	lines.t.Helper()
	lines.lastTag++
	tag := "t" + strconv.Itoa(lines.lastTag)
	if _, err := io.WriteString(lines.socket, tag+" "+text+"\r\n"); err != nil {
		lines.t.Fatal(err)
	}
	var responses []string
	for {
		response := lines.response()
		if answer, tagged := strings.CutPrefix(response, tag+" "); tagged {
			return append(responses, answer)
		}
		responses = append(responses, response)
	}
}

// sendAndRequireOK sends the command, which the server must answer with OK, and returns the untagged responses.
func (lines *imapLines) sendAndRequireOK(text string) []string {
	lines.t.Helper()
	return lines.answered(text, "OK")
}

// answered sends the command, whose tagged response must begin with the status, and returns the
// responses before it.
func (lines *imapLines) answered(text, status string) []string {
	lines.t.Helper()
	responses := lines.command(text)
	if answer := responses[len(responses)-1]; !strings.HasPrefix(answer, status+" ") {
		lines.t.Fatalf("%q got %q after %q", text, answer, responses[:len(responses)-1])
	}
	return responses[:len(responses)-1]
}

// requireResponses fails the test unless the responses are the expected ones.
func requireResponses(t testing.TB, responses []string, expected ...string) {
	t.Helper()
	if fmt.Sprintf("%q", responses) != fmt.Sprintf("%q", expected) {
		t.Errorf("the server sent\n%q\nin place of\n%q", responses, expected)
	}
}

const testMessage = "From: Someone <someone@example.com>\r\nTo: me@example.org\r\nSubject: a test\r\nDate: Wed, 04 Mar 2026 05:06:07 +0100\r\nMessage-ID: <1@example.com>\r\n\r\nA line of text.\r\n"

// appendMessage stores the message in the mailbox with the flags through APPEND.
func (lines *imapLines) appendMessage(mailboxName, flags, content string) {
	lines.t.Helper()
	lines.sendAndRequireOK(fmt.Sprintf("APPEND %s (%s) {%d+}\r\n%s", mailboxName, flags, len(content), content))
}

// send writes the text to the socket as given.
func (lines *imapLines) send(text string) {
	lines.t.Helper()
	if _, err := io.WriteString(lines.socket, text); err != nil {
		lines.t.Fatal(err)
	}
}

// ended fails the test unless the server's next response begins with "* BYE" and ends the connection.
func (lines *imapLines) ended() {
	lines.t.Helper()
	if response := lines.response(); !strings.HasPrefix(response, "* BYE ") {
		lines.t.Errorf("the server sent %q on a connection that it had to end", response)
	}
	lines.socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	if line, err := lines.reader.ReadString('\n'); err != io.EOF {
		lines.t.Errorf("the server sent %q, %v after its BYE", line, err)
	}
}

func TestIMAPServerNamesItsCapabilities(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	requireResponses(t, lines.sendAndRequireOK("CAPABILITY"), "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ IDLE NAMESPACE UIDPLUS MOVE UNSELECT CHILDREN SPECIAL-USE ID ENABLE")
	requireResponses(t, lines.sendAndRequireOK(`ID ("name" "a test")`), `* ID ("name" "solomail")`)
	requireResponses(t, lines.sendAndRequireOK("ID NIL"), `* ID ("name" "solomail")`)
	requireResponses(t, lines.sendAndRequireOK("NOOP"))
	lines.answered("UNKNOWN", "BAD")
	lines.answered("SELECT INBOX", "BAD")
	lines.answered(`LIST "" "*"`, "BAD")
	lines.send("\r\n")
	if response := lines.response(); !strings.HasPrefix(response, "* BAD ") {
		t.Errorf("an empty line got %q", response)
	}
	lines.sendAndRequireOK(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	requireResponses(t, lines.sendAndRequireOK("ENABLE UTF8=ACCEPT"), "* ENABLED")
	requireResponses(t, lines.command("LOGOUT"), "* BYE The server closes the connection.", "OK The session has ended.")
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
		lines.sendAndRequireOK(login)
		lines.sendAndRequireOK("ENABLE UTF8=ACCEPT")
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
		requireResponses(t, responses, "NO [AUTHENTICATIONFAILED] The login failed.")
		if attempt < loginAttempts-1 {
			lines.sendAndRequireOK("NOOP")
		}
	}
	lines.ended()
}

func TestIMAPConnectionEndsAfterTooManyCommandsWithoutLogin(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	for range loginCommands {
		lines.sendAndRequireOK("NOOP")
	}
	lines.send("t NOOP\r\n")
	lines.ended()
	lines = loggedIn(t, address, encryption)
	for range loginCommands + 1 {
		lines.sendAndRequireOK("NOOP")
	}
}

func TestIMAPLineMustBeShortAndEndWithCRLF(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	lines.sendAndRequireOK("NOOP" + strings.Repeat(" ", commandBytes-len("t1 NOOP\r\n")))
	lines.send("t2 NOOP" + strings.Repeat(" ", commandBytes-len("t2 NOOP\r\n")+1) + "\r\n")
	lines.ended()
	for _, line := range []string{"t NOOP\n", "t NO\rOP\r\n", "t NOOP\x00\r\n", "t NOOP\r\r\n"} {
		lines := dialIMAP(t, address, encryption)
		lines.send(line + "t NOOP\r\n")
		lines.ended()
	}
}

func TestIMAPLiteralsStayWithinTheCommandBytes(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	// A client that waits for the continuation request has sent nothing after the refusal.
	requireResponses(t, lines.command(fmt.Sprintf("LIST {%d}", commandBytes)), "NO [TOOBIG] The command is larger than this server takes.")
	requireResponses(t, lines.command(fmt.Sprintf("APPEND INBOX {%d}", commandBytes+messageBytes)), "NO [TOOBIG] The command is larger than this server takes.")
	lines.sendAndRequireOK("NOOP")
	lines.sendAndRequireOK(fmt.Sprintf("LIST {%d+}\r\n%s \"*\"", commandBytes-100, strings.Repeat("a", commandBytes-100)))
	message := "Subject: a large message\r\n\r\n" + strings.Repeat("a", messageBytes)
	lines.sendAndRequireOK(fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(message), message))
	// The bytes of a literal that comes without a wait would arrive as commands, so the connection ends.
	lines.send(fmt.Sprintf("t APPEND INBOX {%d+}\r\n", commandBytes+messageBytes))
	lines.ended()
	lines = loggedIn(t, address, encryption)
	lines.send(fmt.Sprintf("t LIST {%d+}\r\n", commandBytes))
	lines.ended()
	lines = loggedIn(t, address, encryption)
	lines.send("t LIST {99999999999999999999+}\r\n")
	lines.ended()
	// Several literals of one command count together.
	lines = loggedIn(t, address, encryption)
	half := strings.Repeat("a", commandBytes/2)
	lines.send(fmt.Sprintf("t LIST {%d+}\r\n%s {%d+}\r\n", len(half), half, len(half)))
	lines.ended()
	// Before the login, the message of an APPEND adds nothing to the bound.
	lines = dialIMAP(t, address, encryption)
	lines.send(fmt.Sprintf("t APPEND INBOX {%d+}\r\n", commandBytes))
	lines.ended()
}

func TestIMAPLiteralIsDataWhateverItHolds(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := dialIMAP(t, address, encryption)
	// The password holds lines that would log in and log out as commands.
	password := "x\r\ns1 LOGIN " + testUser + ` "` + testPassword + `"` + "\r\ns2 LOGOUT\r\n"
	requireResponses(t, lines.command(fmt.Sprintf("LOGIN %s {%d+}\r\n%s", testUser, len(password), password)), "NO [AUTHENTICATIONFAILED] The login failed.")
	lines.answered("STATUS INBOX (MESSAGES)", "BAD")
	lines.sendAndRequireOK(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	// A marker inside a quoted string still announces a literal, and the command is outside the grammar.
	requireResponses(t, lines.command("CREATE \"a {4+}\r\nt9 x"), "BAD The command's arguments are outside of its grammar.")
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "a*"`))
	// The message holds a line that is a command, and the mailbox takes it as a part of the message.
	message := "Subject: a\r\n\r\nt7 DELETE Trash\r\n"
	lines.sendAndRequireOK(fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(message), message))
	requireResponses(t, lines.sendAndRequireOK(`LIST "" Trash`), `* LIST (\HasNoChildren \Trash) "." "Trash"`)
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
	// Each clock starts before the server's own, and the upper bound is the timeout of the other state.
	_, address, encryption := startIMAPWithTimeouts(t, shortTimeout, imapIdleTimeout, messageTimeout)
	connected := time.Now()
	lines := dialIMAP(t, address, encryption)
	lines.ended()
	if waited := time.Since(connected); waited < shortTimeout || waited > imapIdleTimeout {
		t.Errorf("the connection without a login ended after %v", waited)
	}
	_, address, encryption = startIMAPWithTimeouts(t, timeout, shortIMAPIdleTimeout, shortMessageTimeout)
	connected = time.Now()
	lines = loggedIn(t, address, encryption)
	lines.ended()
	if waited := time.Since(connected); waited < shortIMAPIdleTimeout || waited > timeout {
		t.Errorf("the connection with a login ended after %v", waited)
	}
	// A literal that stops arriving ends the connection as well.
	lines = loggedIn(t, address, encryption)
	lines.send("t APPEND INBOX {10+}\r\nabc")
	if line, err := lines.reader.ReadString('\n'); err != io.EOF {
		t.Errorf("the server sent %q, %v for a literal that stopped", line, err)
	}
}

func TestIMAPListsMailboxesByPattern(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	requireResponses(t, lines.sendAndRequireOK("NAMESPACE"), `* NAMESPACE (("" ".")) NIL NIL`)
	for _, name := range []string{"Lists.Go.Announce", `"Lists.Other One"`, "Listless"} {
		lines.sendAndRequireOK("CREATE " + name)
	}
	all := []string{
		`* LIST (\HasNoChildren \Archive) "." "Archive"`, `* LIST (\HasNoChildren \Drafts) "." "Drafts"`, `* LIST (\HasNoChildren) "." "INBOX"`, `* LIST (\HasNoChildren \Junk) "." "Junk"`,
		`* LIST (\HasNoChildren) "." "Listless"`, `* LIST (\HasChildren) "." "Lists"`, `* LIST (\HasChildren) "." "Lists.Go"`, `* LIST (\HasNoChildren) "." "Lists.Go.Announce"`,
		`* LIST (\HasNoChildren) "." "Lists.Other One"`, `* LIST (\HasNoChildren \Sent) "." "Sent"`, `* LIST (\HasNoChildren \Trash) "." "Trash"`,
	}
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "*"`), all...)
	requireResponses(t, lines.sendAndRequireOK(`LIST "" *`), all...)
	requireResponses(t, lines.sendAndRequireOK(`LIST (SUBSCRIBED) "" "*" RETURN (CHILDREN SPECIAL-USE)`), all...)
	requireResponses(t, lines.sendAndRequireOK(`LSUB "" "*"`), strings.Split(strings.ReplaceAll(strings.Join(all, "\n"), "* LIST", "* LSUB"), "\n")...)
	requireResponses(t, lines.sendAndRequireOK(`LIST "" ""`), `* LIST (\Noselect) "." ""`)
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "%"`), all[0], all[1], all[2], all[3], all[4], all[5], all[9], all[10])
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "Lists.%"`), all[6], all[8])
	requireResponses(t, lines.sendAndRequireOK(`LIST "Lists." "%"`), all[6], all[8])
	requireResponses(t, lines.sendAndRequireOK(`LIST "Lists." "*"`), all[6], all[7], all[8])
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "List%"`), all[4], all[5])
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "*.%nn*"`), all[7])
	requireResponses(t, lines.sendAndRequireOK(`LIST "" inbox`), all[2])
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "lists"`))
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "(a|b)[c]+\\"`))
	requireResponses(t, lines.sendAndRequireOK(`LIST (SPECIAL-USE) "" "*"`), all[0], all[1], all[3], all[9], all[10])
	requireResponses(t, lines.sendAndRequireOK(`SUBSCRIBE Lists`))
	requireResponses(t, lines.sendAndRequireOK(`UNSUBSCRIBE Lists`))
	lines.answered(`LIST ""`, "BAD")
	lines.answered(`LIST "" ("*")`, "BAD")
}

func TestIMAPMailboxNamesStayInsideTheDataDirectory(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	before := fileNames(t, serving.store.directory)
	literal := func(name string) string { return fmt.Sprintf("{%d+}\r\n%s", len(name), name) }
	for _, name := range []string{
		"..", ".", "../outside", "a/b", `"a\\b"`, "/tmp/outside", ".hidden", ".solomail.json", "a..b", ".a", "queue", `"a*"`, `"a%"`, `""`, "INBOX", "inbox", "Trash",
		literal("a\r\nb"), literal("a\x01b"), literal("a\x7fb"), literal("caf\xc3\xa9"), literal("a/../../b"), strings.Repeat("a", 256), "Trash.. ",
	} {
		lines.answered("CREATE "+name, "NO")
		lines.answered("RENAME Junk "+name, "NO")
		if name != "INBOX" && name != "inbox" && name != "Trash" {
			lines.answered("SELECT "+name, "NO")
			lines.answered("DELETE "+name, "NO")
			lines.answered("STATUS "+name+" (MESSAGES)", "NO")
			lines.answered("APPEND "+name+" {1+}\r\na", "NO")
		}
	}
	if after := fileNames(t, serving.store.directory); !slices.Equal(after, before) {
		t.Errorf("the data directory went from %v to %v", before, after)
	}
	// A name of the longest length and one with each other printable character are mailboxes.
	lines.sendAndRequireOK("CREATE " + strings.Repeat("a", 255))
	lines.sendAndRequireOK(`CREATE "a b!#$&'()+,-:;<=>?@[]^_{|}~` + "`" + `"`)
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "a b*"`), `* LIST (\HasNoChildren) "." "a b!#$&'()+,-:;<=>?@[]^_{|}~`+"`"+`"`)
}

func TestIMAPCreatesRenamesAndDeletesMailboxes(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	lines.sendAndRequireOK("CREATE Projects.Mail.")
	lines.answered("CREATE Projects", "NO")
	lines.answered("CREATE projects.Mail", "OK")
	below, _ := serving.store.existing("Projects.Mail")
	if _, err := below.deliver(strings.NewReader(testMessage), []string{`\Seen`}, time.Now()); err != nil {
		t.Fatal(err)
	}
	requireResponses(t, lines.sendAndRequireOK("STATUS Projects.Mail (MESSAGES UIDNEXT UNSEEN RECENT DELETED SIZE)"), fmt.Sprintf(`* STATUS "Projects.Mail" (MESSAGES 1 UIDNEXT 2 UNSEEN 0 RECENT 0 DELETED 0 SIZE %d)`, len(testMessage)))
	lines.answered("STATUS Projects.Mail (MESSAGES OTHER)", "BAD")
	lines.answered("STATUS Projects.Mail MESSAGES", "BAD")
	lines.answered("STATUS Absent (MESSAGES)", "NO")
	lines.answered("DELETE Projects", "NO")
	lines.answered("DELETE INBOX", "NO")
	lines.answered("DELETE Absent", "NO")
	lines.answered("RENAME INBOX Other", "NO")
	lines.answered("RENAME Absent Other", "NO")
	lines.answered("RENAME Projects Trash", "NO")
	lines.answered("RENAME Projects Projects.Below", "NO")
	lines.sendAndRequireOK("RENAME Projects Work.Current")
	requireResponses(t, lines.sendAndRequireOK(`LIST "" "*o*"`), `* LIST (\HasChildren) "." "Work"`, `* LIST (\HasChildren) "." "Work.Current"`, `* LIST (\HasNoChildren) "." "Work.Current.Mail"`, `* LIST (\HasChildren) "." "projects"`, `* LIST (\HasNoChildren) "." "projects.Mail"`)
	requireResponses(t, lines.sendAndRequireOK("STATUS Work.Current.Mail (MESSAGES UIDNEXT)"), `* STATUS "Work.Current.Mail" (MESSAGES 1 UIDNEXT 2)`)
	if content, err := os.ReadFile(filepath.Join(serving.store.directory, "Work.Current.Mail", "1")); err != nil || string(content) != testMessage {
		t.Errorf("the renamed mailbox's file holds %q, %v", content, err)
	}
	for _, name := range []string{"Work.Current.Mail", "Work.Current", "Work", "projects.Mail", "projects", "Trash"} {
		lines.sendAndRequireOK("DELETE " + name)
	}
	if names := fileNames(t, serving.store.directory); !slices.Equal(names, []string{"Archive", "Drafts", "INBOX", "Junk", "Sent"}) {
		t.Errorf("the data directory holds %v", names)
	}
	// A mailbox that takes a deleted one's name takes another UIDVALIDITY.
	lines.sendAndRequireOK("CREATE Again")
	first := lines.sendAndRequireOK("STATUS Again (UIDVALIDITY)")
	lines.sendAndRequireOK("DELETE Again")
	lines.sendAndRequireOK("CREATE Again")
	if second := lines.sendAndRequireOK("STATUS Again (UIDVALIDITY)"); second[0] == first[0] {
		t.Errorf("the mailbox that took a deleted one's name has %q again", second)
	}
	// A new process finds the mailboxes that the directory holds and creates each one that its start needs.
	reopened, err := openStore(serving.store.directory)
	if err != nil {
		t.Fatal(err)
	}
	if names := slices.Sorted(maps.Keys(reopened.mailboxes)); !slices.Equal(names, []string{"Again", "Archive", "Drafts", "INBOX", "Junk", "Sent", "Trash"}) {
		t.Errorf("the reopened store holds %v", names)
	}
}

func TestIMAPSelectReportsTheMailbox(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	lines.appendMessage("INBOX", `\Seen $Forwarded`, testMessage)
	lines.appendMessage("INBOX", `\Flagged`, testMessage)
	inbox, _ := serving.store.existing("INBOX")
	selection := func(access string) []string {
		return []string{
			`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Forwarded)`, "* 2 EXISTS", "* 0 RECENT", `* OK [UNSEEN 2] This is the first message without the \Seen flag.`,
			`* OK [PERMANENTFLAGS (\Answered \Flagged \Deleted \Seen \Draft $Forwarded \*)] The mailbox keeps these flags and each keyword.`,
			"* OK [UIDNEXT 3] The next message takes this UID.", fmt.Sprintf("* OK [UIDVALIDITY %d] The UIDs hold under this number.", inbox.state.UIDValidity), access,
		}
	}
	requireResponses(t, lines.command("SELECT inbox"), selection("OK [READ-WRITE] The mailbox is selected.")...)
	requireResponses(t, lines.command("EXAMINE INBOX"), selection("OK [READ-ONLY] The mailbox is selected for reading.")...)
	lines.answered("STORE 1 +FLAGS (\\Deleted)", "NO")
	lines.answered("EXPUNGE", "NO")
	lines.answered("MOVE 1 Trash", "NO")
	lines.sendAndRequireOK("CLOSE")
	lines.answered("FETCH 1 FLAGS", "BAD")
	lines.answered("CLOSE", "BAD")
	// A failed SELECT leaves no mailbox selected.
	lines.sendAndRequireOK("SELECT INBOX")
	lines.answered("SELECT Absent", "NO")
	lines.answered("FETCH 1 FLAGS", "BAD")
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK("UNSELECT")
	lines.answered("UNSELECT", "BAD")
	lines.sendAndRequireOK("SELECT Trash")
	requireResponses(t, lines.sendAndRequireOK("CHECK"))
}

func TestIMAPFetchReturnsEachItem(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for index := range 4 {
		lines.sendAndRequireOK(fmt.Sprintf("APPEND INBOX (%s) \"%2d-Mar-2026 05:06:07 +0100\" {%d+}\r\n%s", []string{`\Seen`, "", "$Label", `\Draft \Seen`}[index], index+1, len(testMessage), testMessage))
	}
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK(`UID STORE 2 +FLAGS.SILENT (\Deleted)`)
	lines.sendAndRequireOK("EXPUNGE")
	requireResponses(t, lines.sendAndRequireOK("FETCH 1:* (UID FLAGS)"), `* 1 FETCH (UID 1 FLAGS (\Seen))`, "* 2 FETCH (UID 3 FLAGS ($Label))", `* 3 FETCH (UID 4 FLAGS (\Draft \Seen))`)
	requireResponses(t, lines.sendAndRequireOK("FETCH 3:2 UID"), "* 2 FETCH (UID 3)", "* 3 FETCH (UID 4)")
	requireResponses(t, lines.sendAndRequireOK("FETCH *,1 UID"), "* 1 FETCH (UID 1)", "* 3 FETCH (UID 4)")
	requireResponses(t, lines.sendAndRequireOK("UID FETCH 2:3 FLAGS"), "* 2 FETCH (UID 3 FLAGS ($Label))")
	requireResponses(t, lines.sendAndRequireOK("UID FETCH 9:* (FLAGS UID)"), `* 3 FETCH (UID 4 FLAGS (\Draft \Seen))`)
	requireResponses(t, lines.sendAndRequireOK("UID FETCH 2 FLAGS"))
	requireResponses(t, lines.sendAndRequireOK("FETCH 2 FAST"), fmt.Sprintf(`* 2 FETCH (FLAGS ($Label) INTERNALDATE "03-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)))
	envelope := `ENVELOPE ("Wed, 04 Mar 2026 05:06:07 +0100" "a test" (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) ((NIL NIL "me" "example.org")) NIL NIL NIL "<1@example.com>")`
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 ALL"), fmt.Sprintf(`* 1 FETCH (FLAGS (\Seen) INTERNALDATE "01-Mar-2026 05:06:07 +0100" RFC822.SIZE %d %s)`, len(testMessage), envelope))
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 FULL"), fmt.Sprintf(`* 1 FETCH (FLAGS (\Seen) INTERNALDATE "01-Mar-2026 05:06:07 +0100" RFC822.SIZE %d %s BODY ("text" "plain" NIL NIL NIL "7BIT" 17 1))`, len(testMessage), envelope))
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 BODYSTRUCTURE"), `* 1 FETCH (BODYSTRUCTURE ("text" "plain" NIL NIL NIL "7BIT" 17 1 NIL NIL NIL NIL))`)
	header, text, _ := strings.Cut(testMessage, "\r\n\r\n")
	header += "\r\n\r\n"
	literal := func(content string) string { return fmt.Sprintf("{%d}\r\n%s", len(content), content) }
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 (BODY.PEEK[] BODY.PEEK[HEADER] BODY.PEEK[TEXT] BODY.PEEK[1] BODY.PEEK[1.MIME] BODY.PEEK[2])"),
		"* 1 FETCH (BODY[] "+literal(testMessage)+" BODY[HEADER] "+literal(header)+" BODY[TEXT] "+literal(text)+" BODY[1] "+literal(text)+" BODY[1.MIME] "+literal(header)+" BODY[2] {0}\r\n)")
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 (RFC822.HEADER body.peek[header.fields (subject DATE)] BODY.PEEK[HEADER.FIELDS.NOT (From To Subject Date)])"),
		"* 1 FETCH (RFC822.HEADER "+literal(header)+" BODY[header.fields (subject DATE)] "+literal("Subject: a test\r\nDate: Wed, 04 Mar 2026 05:06:07 +0100\r\n\r\n")+" BODY[HEADER.FIELDS.NOT (From To Subject Date)] "+literal("Message-ID: <1@example.com>\r\n\r\n")+")")
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 (BODY.PEEK[]<0.4> BODY.PEEK[TEXT]<2.6> BODY.PEEK[TEXT]<10.100> BODY.PEEK[TEXT]<100.5> BODY.PEEK[TEXT]<9223372036854775807.9223372036854775807> BODY.PEEK[TEXT]<1.9223372036854775807>)"),
		"* 1 FETCH (BODY[]<0> {4}\r\nFrom BODY[TEXT]<2> {6}\r\nline o BODY[TEXT]<10> {7}\r\ntext.\r\n BODY[TEXT]<100> {0}\r\n BODY[TEXT]<9223372036854775807> {0}\r\n BODY[TEXT]<1> {16}\r\n line of text.\r\n)")
	for _, malformed := range []string{
		"FETCH 4 FLAGS", "FETCH 0 FLAGS", "FETCH 1:0 FLAGS", "FETCH 1, FLAGS", "FETCH a FLAGS", "FETCH 1 OTHER", "FETCH 1 ()", "FETCH 1", "FETCH 1 FLAGS UID", "FETCH 1 (FLAGS (UID))",
		"FETCH 1 BODY[OTHER]", "FETCH 1 BODY[MIME]", "FETCH 1 BODY[0]", "FETCH 1 BODY[1.OTHER]", "FETCH 1 BODY[HEADER.FIELDS]", "FETCH 1 BODY[HEADER.FIELDS subject]", "FETCH 1 BODY[TEXT (a)]",
		"FETCH 1 BODY[]<0>", "FETCH 1 BODY[]<0.0>", "FETCH 1 BODY[]<a.1>", "FETCH 1 BODY[]<99999999999999999999.1>", "FETCH 1 BODY[", "FETCH 4294967296 FLAGS", "FETCH +1 FLAGS", "FETCH -1 FLAGS",
		"FETCH 1 BODY[" + strings.Repeat("1.", 30) + "1]",
	} {
		lines.answered(malformed, "BAD")
	}
	// A UID or a UID range that the mailbox lacks names no message.
	requireResponses(t, lines.sendAndRequireOK("UID FETCH 100:200,4294967295 FLAGS"))
}

func TestIMAPFetchOfASectionSetsTheSeenFlag(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	lines.appendMessage("INBOX", "", testMessage)
	lines.sendAndRequireOK("EXAMINE INBOX")
	lines.sendAndRequireOK("FETCH 1 BODY[]")
	lines.sendAndRequireOK("SELECT INBOX")
	for _, peeking := range []string{"BODY.PEEK[]", "RFC822.HEADER", "ENVELOPE", "BODYSTRUCTURE", "RFC822.SIZE"} {
		if responses := lines.sendAndRequireOK("FETCH 1 " + peeking); len(responses) != 1 {
			t.Errorf("the fetch of %s got %q", peeking, responses)
		}
	}
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 FLAGS"), "* 1 FETCH (FLAGS ())")
	if responses := lines.sendAndRequireOK("FETCH 1 RFC822.TEXT"); len(responses) != 2 || responses[1] != `* 1 FETCH (UID 1 FLAGS (\Seen))` {
		t.Errorf("the first fetch of the text got %q", responses)
	}
	if responses := lines.sendAndRequireOK("FETCH 1 (BODY[1] RFC822)"); len(responses) != 1 {
		t.Errorf("the second fetch of the text got %q", responses)
	}
}

func TestIMAPFetchAnswersForMalformedMail(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	nested := ""
	for range 2 * entityDepth {
		nested += "Content-Type: message/rfc822\r\n\r\n"
	}
	malformed := []string{
		"no header at all",
		"\r\n",
		"From: <<<\r\nTo: unclosed \"quote\r\nDate: never\r\nSubject: \xff\xfe \"quoted\" \\ back\r\nContent-Type: ///\r\n\r\nbody",
		"Content-Type: multipart/mixed\r\n\r\n--\r\nno boundary parameter\r\n",
		"Content-Type: multipart/mixed; boundary=b\r\n\r\nno delimiter line\r\n",
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nan open part",
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b--\r\n",
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n--b\r\n--b--\r\n",
		"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\n----\r\n",
		"Content-Type: message/rfc822\r\n\r\n",
		"Content-Type: text/plain; charset=\"unclosed\r\nContent-Disposition: ; =\r\nContent-Transfer-Encoding: \x01\r\n\r\nbody",
		nested + "Subject: deep\r\n\r\nbody",
		"From: a@example.com\nSubject: bare line feeds\n\nbody\n",
		"From: =?utf-8?q?=FF=FE?= <a@example.com>, (comment) <>, group: b@example.com;\r\n\r\n",
	}
	for _, content := range malformed {
		lines.appendMessage("INBOX", "", content)
	}
	lines.sendAndRequireOK("SELECT INBOX")
	responses := lines.sendAndRequireOK("FETCH 1:* (ENVELOPE BODY BODYSTRUCTURE BODY.PEEK[] BODY.PEEK[HEADER] BODY.PEEK[TEXT] BODY.PEEK[1] BODY.PEEK[1.MIME] BODY.PEEK[1.1.1.1] BODY.PEEK[1.HEADER] BODY.PEEK[1.TEXT] BODY.PEEK[HEADER.FIELDS (From)])")
	if len(responses) != len(malformed) {
		t.Fatalf("the fetch got %d responses for %d messages", len(responses), len(malformed))
	}
	for index, response := range responses {
		// The response holds the message whole, and its lists close as often as they open outside of strings.
		if !strings.Contains(response, fmt.Sprintf("BODY[] {%d}\r\n%s BODY[HEADER] {", len(malformed[index]), malformed[index])) {
			t.Errorf("message %d came back as %q", index+1, response)
		}
		structure, _, _ := strings.Cut(response, " BODY[] {")
		depth, inString := 0, false
		for position := 0; position < len(structure); position++ {
			switch character := structure[position]; {
			case !inString && character == '{':
				closing := strings.Index(structure[position:], "}\r\n")
				size, err := strconv.Atoi(structure[position+1 : position+max(closing, 1)])
				if closing < 0 || err != nil {
					t.Fatalf("message %d has a broken literal in %q", index+1, structure)
				}
				position += closing + 2 + size
			case inString && character == '\\':
				position++
			case character == '"':
				inString = !inString
			case !inString && character == '(':
				depth++
			case !inString && character == ')':
				depth--
			}
		}
		if depth != 1 || inString {
			t.Errorf("message %d has the unbalanced structure %q", index+1, structure)
		}
	}
	lines.sendAndRequireOK(`SEARCH OR (FROM a TO b SUBJECT c) (SENTSINCE 1-Jan-2020 BODY body TEXT deep HEADER Content-Type multipart)`)
}

func TestIMAPStoreChangesFlags(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for range 3 {
		lines.appendMessage("INBOX", "", testMessage)
	}
	lines.sendAndRequireOK("SELECT INBOX")
	requireResponses(t, lines.sendAndRequireOK(`STORE 1:2 +FLAGS (\Seen $Label)`), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Label)`, `* 1 FETCH (UID 1 FLAGS (\Seen $Label))`, `* 2 FETCH (UID 2 FLAGS (\Seen $Label))`)
	requireResponses(t, lines.sendAndRequireOK(`STORE 2 +FLAGS \seen \FLAGGED $label`), `* 2 FETCH (UID 2 FLAGS (\Seen $Label \Flagged))`)
	requireResponses(t, lines.sendAndRequireOK(`STORE 2 -FLAGS (\Seen $LABEL \Draft)`), `* 2 FETCH (UID 2 FLAGS (\Flagged))`)
	requireResponses(t, lines.sendAndRequireOK(`UID STORE 3 FLAGS (\Answered \Deleted)`), `* 3 FETCH (UID 3 FLAGS (\Answered \Deleted))`)
	requireResponses(t, lines.sendAndRequireOK(`STORE 3 FLAGS ()`), `* 3 FETCH (UID 3 FLAGS ())`)
	requireResponses(t, lines.sendAndRequireOK(`STORE 3 FLAGS.SILENT (\Draft)`))
	requireResponses(t, lines.sendAndRequireOK(`STORE 3 +flags.silent (\Draft)`))
	requireResponses(t, lines.sendAndRequireOK(`UID STORE 7 +FLAGS (\Seen)`))
	requireResponses(t, lines.sendAndRequireOK("FETCH 1:* FLAGS"), `* 1 FETCH (FLAGS (\Seen $Label))`, `* 2 FETCH (FLAGS (\Flagged))`, `* 3 FETCH (FLAGS (\Draft))`)
	for _, malformed := range []string{`STORE 1 +FLAGS (\Recent)`, `STORE 1 +FLAGS (\Other)`, `STORE 1 +FLAGS ("quoted")`, `STORE 1 +FLAGS ((a))`, `STORE 1 FLAGS`, `STORE 1 OTHER (\Seen)`, `STORE 4 +FLAGS (\Seen)`, `STORE 1 +FLAGS (a]b)`, `STORE 1 +FLAGS \*`} {
		lines.answered(malformed, "BAD")
	}
	// The state file holds the flags, so another process finds them.
	reopened, err := openMailbox(filepath.Join(serving.store.directory, "INBOX"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if messages := reopened.state.Messages; len(messages) != 3 || !slices.Equal(messages[0].Flags, []string{`\Seen`, "$Label"}) || !slices.Equal(messages[1].Flags, []string{`\Flagged`}) || !slices.Equal(messages[2].Flags, []string{`\Draft`}) {
		t.Errorf("the state file holds %+v", messages)
	}
	keywords := ""
	for index := range flagLimit {
		keywords += " keyword" + strconv.Itoa(index)
	}
	lines.sendAndRequireOK("STORE 2 FLAGS.SILENT (" + keywords[1:] + ")")
	lines.answered("STORE 2 +FLAGS.SILENT (another)", "NO")
	lines.answered("STORE 1 FLAGS.SILENT (another"+keywords+")", "NO")
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 FLAGS"), `* 1 FETCH (FLAGS (\Seen $Label))`)
}

func TestIMAPExpungeRemovesDeletedMessages(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for range 6 {
		lines.appendMessage("INBOX", "", testMessage)
	}
	inbox, _ := serving.store.existing("INBOX")
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK(`STORE 2,4:6 +FLAGS.SILENT (\Deleted)`)
	requireResponses(t, lines.sendAndRequireOK("UID EXPUNGE 4:5,9"), "* 4 EXPUNGE", "* 4 EXPUNGE")
	requireResponses(t, lines.sendAndRequireOK("UID EXPUNGE 1"))
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{1, 2, 3, 6}) {
		t.Errorf("after UID EXPUNGE the mailbox holds the UIDs %v", uids)
	}
	requireResponses(t, lines.sendAndRequireOK("EXPUNGE"), "* 2 EXPUNGE", "* 3 EXPUNGE")
	requireResponses(t, lines.sendAndRequireOK("EXPUNGE"))
	lines.answered("EXPUNGE 1", "BAD")
	lines.answered("UID EXPUNGE a", "BAD")
	lines.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Deleted)`)
	lines.sendAndRequireOK("EXAMINE INBOX")
	lines.sendAndRequireOK("CLOSE")
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{1, 3}) {
		t.Errorf("after CLOSE of a mailbox selected for reading it holds the UIDs %v", uids)
	}
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK("UNSELECT")
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK("CLOSE")
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{3}) {
		t.Errorf("after CLOSE the mailbox holds the UIDs %v", uids)
	}
	requireResponses(t, lines.sendAndRequireOK("STATUS INBOX (MESSAGES UIDNEXT)"), `* STATUS "INBOX" (MESSAGES 1 UIDNEXT 7)`)
}

func TestIMAPAppendStoresAMessage(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	inbox, _ := serving.store.existing("INBOX")
	appended := func(uid int) string {
		return fmt.Sprintf("OK [APPENDUID %d %d] The disk holds the message.", inbox.state.UIDValidity, uid)
	}
	message := fmt.Sprintf("{%d+}\r\n%s", len(testMessage), testMessage)
	before := time.Now().Truncate(time.Second)
	requireResponses(t, lines.command("APPEND INBOX "+message), appended(1))
	requireResponses(t, lines.command(`APPEND inbox (\Seen $Label) `+message), appended(2))
	requireResponses(t, lines.command(`APPEND INBOX " 4-Mar-2026 05:06:07 -0800" `+message), appended(3))
	requireResponses(t, lines.command(`APPEND INBOX () "14-Mar-2026 05:06:07 +0000" `+message), appended(4))
	lines.send(fmt.Sprintf("s1 APPEND INBOX {%d}\r\n", len(testMessage)))
	if response := lines.response(); !strings.HasPrefix(response, "+ ") {
		t.Fatalf("the literal got %q", response)
	}
	lines.send(testMessage + "\r\n")
	if response := lines.response(); response != "s1 "+appended(5) {
		t.Errorf("the APPEND got %q", response)
	}
	for _, refused := range []struct{ arguments, status string }{
		{"Absent " + message, "NO [TRYCREATE]"}, {"INBOX {0+}\r\n", "BAD"}, {`INBOX "a quoted message"`, "OK"}, {"INBOX atom", "BAD"}, {"INBOX", "BAD"},
		{`INBOX (\Recent) ` + message, "BAD"}, {`INBOX "4-Mar-2026" ` + message, "BAD"}, {`INBOX "32-Mar-2026 05:06:07 +0000" ` + message, "BAD"}, {`INBOX 4-Mar-2026 ` + message, "BAD"},
		{`INBOX "14-Mar-2026 05:06:07 +0000" () ` + message, "BAD"}, {`INBOX () () ` + message, "BAD"}, {`INBOX () "14-Mar-2026 05:06:07 +0000" x ` + message, "BAD"}, {"(INBOX) " + message, "BAD"},
	} {
		lines.answered("APPEND "+refused.arguments, refused.status)
	}
	lines.sendAndRequireOK("SELECT INBOX")
	literal := fmt.Sprintf("BODY[] {%d}\r\n%s)", len(testMessage), testMessage)
	requireResponses(t, lines.sendAndRequireOK("FETCH 3:4 (FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])"),
		fmt.Sprintf(`* 3 FETCH (FLAGS () INTERNALDATE "04-Mar-2026 05:06:07 -0800" RFC822.SIZE %d %s`, len(testMessage), literal),
		fmt.Sprintf(`* 4 FETCH (FLAGS () INTERNALDATE "14-Mar-2026 05:06:07 +0000" RFC822.SIZE %d %s`, len(testMessage), literal))
	requireResponses(t, lines.sendAndRequireOK("FETCH 2,5 (FLAGS BODY.PEEK[])"), `* 2 FETCH (FLAGS (\Seen $Label) `+literal, "* 5 FETCH (FLAGS () "+literal)
	inbox.stateMutex.Lock()
	defer inbox.stateMutex.Unlock()
	if received := inbox.state.Messages[0].InternalDate; received.Before(before) || received.After(time.Now()) {
		t.Errorf("the message without a date has the internal date %v", received)
	}
}

func TestIMAPCopyAndMoveAddMessagesToAnotherMailbox(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for index := range 5 {
		lines.sendAndRequireOK(fmt.Sprintf("APPEND INBOX (%s) \"%2d-Mar-2026 05:06:07 +0100\" {%d+}\r\n%s", []string{`\Seen`, "", "$Label", "", `\Flagged`}[index], index+1, len(testMessage), testMessage))
	}
	archive, _ := serving.store.existing("Archive")
	inbox, _ := serving.store.existing("INBOX")
	trash, _ := serving.store.existing("Trash")
	lines.sendAndRequireOK("SELECT INBOX")
	lines.sendAndRequireOK(`STORE 2 +FLAGS.SILENT (\Deleted)`)
	lines.sendAndRequireOK("EXPUNGE")
	requireResponses(t, lines.command("COPY 1,3:4 Archive"), fmt.Sprintf("OK [COPYUID %d 1,4:5 1:3] The mailbox holds the copies.", archive.state.UIDValidity))
	requireResponses(t, lines.command("UID COPY 3 archive"), "NO [TRYCREATE] The server holds no mailbox of that name.")
	requireResponses(t, lines.command("UID COPY 3,9 Archive"), fmt.Sprintf("OK [COPYUID %d 3 4] The mailbox holds the copies.", archive.state.UIDValidity))
	requireResponses(t, lines.command("UID COPY 2,9 Archive"), "OK The mailbox holds the copies.")
	requireResponses(t, lines.command("COPY 1 INBOX"), "* 5 EXISTS", fmt.Sprintf("OK [COPYUID %d 1 6] The mailbox holds the copies.", inbox.state.UIDValidity))
	requireResponses(t, lines.command("MOVE 1:2 Trash"), fmt.Sprintf("* OK [COPYUID %d 1,3 1:2] The mailbox holds the copies.", trash.state.UIDValidity), "* 1 EXPUNGE", "* 1 EXPUNGE", "OK The moved messages are gone from this mailbox.")
	requireResponses(t, lines.command("UID MOVE 5:6,77 Trash"), fmt.Sprintf("* OK [COPYUID %d 5:6 3:4] The mailbox holds the copies.", trash.state.UIDValidity), "* 2 EXPUNGE", "* 2 EXPUNGE", "OK The moved messages are gone from this mailbox.")
	requireResponses(t, lines.command("UID MOVE 77 Trash"), "OK The moved messages are gone from this mailbox.")
	for _, malformed := range []string{"COPY 9 Archive", "COPY 1", "COPY 1 (Archive)", "MOVE a Archive", "UID MOVE 1 Archive extra"} {
		lines.answered(malformed, "BAD")
	}
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{4}) {
		t.Errorf("the INBOX holds the UIDs %v", uids)
	}
	lines.sendAndRequireOK("SELECT Archive")
	requireResponses(t, lines.sendAndRequireOK("FETCH 1:* (UID FLAGS INTERNALDATE RFC822.SIZE)"),
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) INTERNALDATE "01-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)), fmt.Sprintf(`* 2 FETCH (UID 2 FLAGS () INTERNALDATE "04-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)),
		fmt.Sprintf(`* 3 FETCH (UID 3 FLAGS (\Flagged) INTERNALDATE "05-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)), fmt.Sprintf(`* 4 FETCH (UID 4 FLAGS ($Label) INTERNALDATE "03-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)))
	for _, uid := range storedUIDs(t, archive) {
		if content, err := os.ReadFile(archive.messagePath(uid)); err != nil || string(content) != testMessage {
			t.Errorf("the copy with UID %d holds %q, %v", uid, content, err)
		}
	}
	// A new process finds each copy with its flags.
	reopened, err := openMailbox(archive.directory, 1)
	if err != nil || len(reopened.state.Messages) != 4 || !slices.Equal(reopened.state.Messages[3].Flags, []string{"$Label"}) {
		t.Errorf("the state file of the copies holds %+v, %v", reopened.state.Messages, err)
	}
}

func TestIMAPSearchMatchesTheAddressesOfAnAddressField(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for _, header := range []string{
		"From: =?utf-8?q?J=C3=BCrgen?= =?utf-8?q?_Gro=C3=9F?= <encoded@example.org>",
		`From: "Last, First" <quoted@example.org>`,
		"From: <commented (a comment (inside one))@ (another) example.org>\r\nTo: commented@example.org (Trailing Name)",
		"From: Folded\r\n Name\r\n\t<folded@example.org>",
		"From: sender@example.org\r\nTo: Friends: first@example.org, Second <second@example.org>;,\r\n Empty:;",
		"From: one@example.org, Two <two@example.org>,\r\n three@example.org",
		"From: one@example.org, <broken (at example.org>\r\nTo: <@>",
	} {
		lines.appendMessage("INBOX", "", header+"\r\n\r\nA line of text.\r\n")
	}
	lines.sendAndRequireOK("SELECT INBOX")
	for _, search := range []struct{ keys, found string }{
		// A key matches a decoded display name, and the field's own text only where the field is malformed.
		{"FROM {7+}\r\njürgen", " 1"}, {"FROM {13+}\r\nJÜRGEN GROSS", ""}, {"FROM {13+}\r\nJÜRGEN GROß", " 1"}, {"FROM =?utf-8", ""}, {"FROM encoded@EXAMPLE.org", " 1"},
		{`FROM "last, first"`, " 2"}, {`FROM "first <quoted@"`, " 2"}, {"FROM {5+}\r\n\"last", ""},
		{"FROM commented@example.org", " 3"}, {"FROM comment", " 3"}, {`FROM "a comment"`, ""}, {"FROM another", ""}, {`TO "trailing name"`, " 3"}, {"TO commented@", " 3"},
		{`FROM "folded name"`, " 4"}, {"FROM folded@example.org", " 4"},
		{"TO friends", " 5"}, {"TO first@example.org", " 5"}, {`TO "second <second@example.org>"`, " 5"}, {"TO empty", " 5"}, {"TO friends:", ""}, {`TO ";"`, ""},
		{"FROM one@", " 6 7"}, {"FROM two", " 6"}, {"FROM three@example.org", " 6"}, {`FROM "one@example.org, two"`, ""}, {`FROM "org, <broken"`, " 7"}, {`FROM "broken (at"`, " 7"}, {"TO <@>", " 7"},
		{"FROM example.org", " 1 2 3 4 5 6 7"}, {`HEADER From "(a comment"`, " 3"}, {"NOT FROM @", ""},
	} {
		requireResponses(t, lines.sendAndRequireOK("SEARCH "+search.keys), "* SEARCH"+search.found)
	}
}

func TestIMAPSearchSelectsByEachKey(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for index, content := range []string{
		testMessage,
		"From: Other <other@example.net>\r\nTo: me@example.org\r\nCc: third@example.net\r\nBcc: hidden@example.net\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\nDate: Thu, 05 Mar 2026 23:30:00 -0500\r\n\r\nA second text with more bytes than the first one holds.\r\n",
		"From: someone@example.com\r\nSubject: no date\r\n\r\nthird\r\n",
	} {
		lines.sendAndRequireOK(fmt.Sprintf("APPEND INBOX (%s) \"%2d-Mar-2026 23:06:07 -0100\" {%d+}\r\n%s", []string{`\Seen \Answered`, `\Flagged $Label`, `\Deleted \Draft`}[index], index+10, len(content), content))
	}
	lines.sendAndRequireOK("SELECT INBOX")
	for _, search := range []struct{ keys, found string }{
		{"ALL", " 1 2 3"}, {"ANSWERED", " 1"}, {"UNANSWERED", " 2 3"}, {"DELETED", " 3"}, {"UNDELETED", " 1 2"}, {"DRAFT", " 3"}, {"UNDRAFT", " 1 2"}, {"FLAGGED", " 2"}, {"UNFLAGGED", " 1 3"},
		{"SEEN", " 1"}, {"UNSEEN", " 2 3"}, {"NEW", ""}, {"OLD", " 1 2 3"}, {"RECENT", ""}, {"KEYWORD $label", " 2"}, {"UNKEYWORD $Label", " 1 3"}, {"KEYWORD other", ""},
		{"FROM someone", " 1 3"}, {"FROM OTHER", " 2"}, {"TO me@example.org", " 1 2"}, {"CC third", " 2"}, {"BCC hidden", " 2"}, {"SUBJECT test", " 1"}, {`SUBJECT "no date"`, " 3"}, {"SUBJECT {4+}\r\ndate", " 3"},
		{"SUBJECT {7+}\r\ngrüße", " 2"}, {"CHARSET UTF-8 SUBJECT {7+}\r\ngrüße", " 2"}, {"CHARSET us-ascii SUBJECT =?utf-8", " 2"}, {"BODY second", " 2"}, {"BODY subject", ""}, {"TEXT subject", " 1 2 3"}, {"TEXT third", " 2 3"},
		{"HEADER Message-ID example", " 1"}, {`HEADER message-id ""`, " 1"}, {`HEADER X-Other ""`, ""}, {"LARGER 150", " 1 2"}, {"SMALLER 150", " 3"}, {fmt.Sprintf("LARGER %d", len(testMessage)), " 2"},
		{"BEFORE 11-Mar-2026", " 1"}, {"ON 11-Mar-2026", " 2"}, {"SINCE 11-Mar-2026", " 2 3"}, {`SINCE "12-Mar-2026"`, " 3"}, {"SENTBEFORE 5-Mar-2026", " 1"}, {"SENTON 5-Mar-2026", " 2"}, {"SENTSINCE 4-Mar-2026", " 1 2"},
		{"2:3", " 2 3"}, {"*", " 3"}, {"2:* UNSEEN", " 2 3"}, {"UID 1,3", " 1 3"}, {"UID 3:*", " 3"}, {"NOT SEEN", " 2 3"}, {"NOT NOT SEEN", " 1"}, {"OR SEEN FLAGGED", " 1 2"}, {"OR SEEN OR FLAGGED DRAFT", " 1 2 3"},
		{"(SEEN ANSWERED)", " 1"}, {"NOT (SEEN ANSWERED) (OR DRAFT FLAGGED)", " 2 3"}, {"OR (FROM someone UNSEEN) (SUBJECT test)", " 1 3"}, {"SEEN FLAGGED", ""}, {"7:9", ""},
	} {
		requireResponses(t, lines.sendAndRequireOK("SEARCH "+search.keys), "* SEARCH"+search.found)
	}
	requireResponses(t, lines.sendAndRequireOK("UID SEARCH UNSEEN"), "* SEARCH 2 3")
	lines.sendAndRequireOK(`STORE 2 +FLAGS.SILENT (\Deleted)`)
	lines.sendAndRequireOK("UID EXPUNGE 2")
	requireResponses(t, lines.sendAndRequireOK("SEARCH UID 3"), "* SEARCH 2")
	requireResponses(t, lines.sendAndRequireOK("UID SEARCH 2"), "* SEARCH 3")
	requireResponses(t, lines.command("SEARCH CHARSET KOI8-R ALL"), "NO [BADCHARSET (US-ASCII UTF-8)] The server searches text in US-ASCII and in UTF-8.")
	for _, malformed := range []string{
		"SEARCH", "SEARCH OTHER", "SEARCH FROM", "SEARCH OR SEEN", "SEARCH NOT", "SEARCH ()", "SEARCH (SEEN", "SEARCH LARGER a", "SEARCH LARGER -1", "SEARCH BEFORE 2026-03-11", "SEARCH BEFORE 32-Mar-2026",
		"SEARCH UID a", "SEARCH KEYWORD", "SEARCH HEADER subject", `SEARCH "ALL"`, "SEARCH FROM (a)", "SEARCH 0", "SEARCH CHARSET", "SEARCH " + strings.Repeat("NOT ", listDepth) + "SEEN",
		"SEARCH " + strings.Repeat("(", listDepth+1) + "SEEN" + strings.Repeat(")", listDepth+1),
	} {
		lines.answered(malformed, "BAD")
	}
}

func TestIMAPSessionLearnsOfChangesFromOtherSessions(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	watching, changing := loggedIn(t, address, encryption), loggedIn(t, address, encryption)
	for range 4 {
		changing.appendMessage("INBOX", "", testMessage)
	}
	watching.sendAndRequireOK("SELECT INBOX")
	changing.sendAndRequireOK("SELECT INBOX")
	changing.sendAndRequireOK(`STORE 2,4 +FLAGS.SILENT (\Deleted)`)
	changing.sendAndRequireOK("EXPUNGE")
	changing.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Flagged)`)
	inbox, _ := serving.store.existing("INBOX")
	if _, err := inbox.deliver(strings.NewReader(testMessage), nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	// FETCH, STORE, and SEARCH by sequence number report flags and arrivals and keep each number's message.
	requireResponses(t, watching.sendAndRequireOK("FETCH 4 UID"), `* 1 FETCH (UID 1 FLAGS (\Flagged))`, "* 5 EXISTS")
	requireResponses(t, watching.sendAndRequireOK("FETCH 2:5 (UID FLAGS)"), "* 3 FETCH (UID 3 FLAGS ())", "* 5 FETCH (UID 5 FLAGS ())")
	requireResponses(t, watching.sendAndRequireOK("SEARCH ALL"), "* SEARCH 1 3 5")
	requireResponses(t, watching.sendAndRequireOK(`STORE 2:3 +FLAGS ($Label)`), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Label)`, "* 3 FETCH (UID 3 FLAGS ($Label))")
	requireResponses(t, watching.sendAndRequireOK("FETCH 2 BODY[]"))
	requireResponses(t, watching.sendAndRequireOK("NOOP"), "* 2 EXPUNGE", "* 3 EXPUNGE")
	requireResponses(t, watching.sendAndRequireOK("FETCH 1:* UID"), "* 1 FETCH (UID 1)", "* 2 FETCH (UID 3)", "* 3 FETCH (UID 5)")
	requireResponses(t, changing.sendAndRequireOK("NOOP"), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Label)`, "* 2 FETCH (UID 3 FLAGS ($Label))", "* 3 EXISTS")
	// A command by UID reports the messages that are gone.
	changing.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Deleted)`)
	changing.sendAndRequireOK("EXPUNGE")
	requireResponses(t, watching.sendAndRequireOK("UID FETCH 3 FLAGS"), "* 2 FETCH (UID 3 FLAGS ($Label))", "* 1 EXPUNGE")
	// A silent STORE of flags that another session has changed since the last report leaves the report to come.
	changing.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Answered)`)
	requireResponses(t, watching.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Seen)`), `* 1 FETCH (UID 3 FLAGS ($Label \Answered \Seen))`)
	// A session keeps the view of a mailbox that another one deletes, and learns that each message is gone.
	watching.appendMessage("Trash", "", testMessage)
	watching.sendAndRequireOK("SELECT Trash")
	changing.sendAndRequireOK("DELETE Trash")
	requireResponses(t, watching.sendAndRequireOK("NOOP"), "* 1 EXPUNGE")
	requireResponses(t, watching.sendAndRequireOK("NOOP"))
	// A mailbox keeps its sessions under a new name.
	watching.sendAndRequireOK("SELECT Sent")
	changing.sendAndRequireOK("RENAME Sent Posted")
	changing.appendMessage("Posted", "", testMessage)
	requireResponses(t, watching.sendAndRequireOK("NOOP"), "* 1 EXISTS")
	requireResponses(t, watching.sendAndRequireOK("FETCH 1 (BODY.PEEK[TEXT])"), "* 1 FETCH (BODY[TEXT] {17}\r\nA line of text.\r\n)")
}

func TestIMAPIdleReportsChangesAsTheyHappen(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	idling, changing := loggedIn(t, address, encryption), loggedIn(t, address, encryption)
	changing.appendMessage("INBOX", "", testMessage)
	idling.sendAndRequireOK("SELECT INBOX")
	changing.sendAndRequireOK("SELECT INBOX")
	idle := func() {
		t.Helper()
		idling.send("i IDLE\r\n")
		if response := idling.response(); !strings.HasPrefix(response, "+ ") {
			t.Fatalf("IDLE got %q", response)
		}
	}
	idle()
	inbox, _ := serving.store.existing("INBOX")
	if _, err := inbox.deliver(strings.NewReader(testMessage), nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	requireResponses(t, []string{idling.response()}, "* 2 EXISTS")
	changing.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Deleted)`)
	requireResponses(t, []string{idling.response()}, `* 1 FETCH (UID 1 FLAGS (\Deleted))`)
	changing.sendAndRequireOK("EXPUNGE")
	requireResponses(t, []string{idling.response()}, "* 1 EXPUNGE")
	changing.sendAndRequireOK("MOVE 1 Trash")
	requireResponses(t, []string{idling.response()}, "* 1 EXPUNGE")
	idling.send("done\r\n")
	requireResponses(t, []string{idling.response()}, "i OK The server has stopped reporting.")
	requireResponses(t, idling.sendAndRequireOK("NOOP"))
	idling.answered("IDLE now", "BAD")
	// A client may idle without a mailbox, and any line but DONE ends the connection.
	idling.sendAndRequireOK("CLOSE")
	idle()
	idling.send("DONE\r\n")
	requireResponses(t, []string{idling.response()}, "i OK The server has stopped reporting.")
	idle()
	idling.send("t NOOP\r\n")
	idling.ended()
	// An idling connection ends after the time that a logged-in client may stay silent.
	_, address, encryption = startIMAPWithTimeouts(t, timeout, shortIMAPIdleTimeout, messageTimeout)
	idling = loggedIn(t, address, encryption)
	began := time.Now()
	idle()
	idling.ended()
	if waited := time.Since(began); waited < shortIMAPIdleTimeout || waited > timeout {
		t.Errorf("the idling connection ended after %v", waited)
	}
}

// A report above the write buffer's size goes to the socket before the IDLE loop's next flush.
func TestIMAPIdleSendsALargeReportAfterTheTimeout(t *testing.T) {
	_, address, encryption := startIMAPWithTimeouts(t, shortTimeout, imapIdleTimeout, messageTimeout)
	idling := loggedIn(t, address, encryption)
	idling.appendMessage("INBOX", "", testMessage)
	idling.sendAndRequireOK("SELECT INBOX")
	idling.send("i IDLE\r\n")
	if response := idling.response(); !strings.HasPrefix(response, "+ ") {
		t.Fatalf("IDLE got %q", response)
	}
	time.Sleep(2 * shortTimeout)
	changing := loggedIn(t, address, encryption)
	changing.sendAndRequireOK("SELECT INBOX")
	keyword := strings.Repeat("k", 5000)
	changing.sendAndRequireOK("STORE 1 +FLAGS.SILENT (" + keyword + ")")
	if response := idling.response(); !strings.HasPrefix(response, "* FLAGS (") || !strings.Contains(response, keyword) {
		t.Fatalf("the idling connection got %q", response)
	}
	requireResponses(t, []string{idling.response()}, "* 1 FETCH (UID 1 FLAGS ("+keyword+"))")
}

func TestIMAPClientThatStopsReadingHoldsNoMailboxLock(t *testing.T) {
	keyword := strings.Repeat("k", 5000)
	for name, stall := range map[string]func(stalled, other *imapLines){
		"during a report": func(stalled, other *imapLines) {
			stalled.send("i IDLE\r\n")
			stalled.response()
			other.sendAndRequireOK("STORE 1 +FLAGS.SILENT (" + keyword + ")")
		},
		"during the responses to STORE": func(stalled, _ *imapLines) {
			stalled.send("s STORE 1 +FLAGS (" + keyword + ")\r\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			serving, address, encryption := startIMAP(t)
			other := loggedIn(t, address, encryption)
			other.appendMessage("INBOX", "", testMessage)
			other.sendAndRequireOK("SELECT INBOX")
			// A pipe is unbuffered, so a write of the server waits until the stalled client reads it.
			certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
			clientEnd, serverEnd := net.Pipe()
			// The close of the pipe itself ends the server's pending write, which a TLS close would wait behind.
			t.Cleanup(func() { clientEnd.Close() })
			go serving.serveConnection(tls.Server(serverEnd, &tls.Config{Certificates: []tls.Certificate{certificate}}))
			socket := tls.Client(clientEnd, &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"})
			stalled := &imapLines{t: t, socket: socket, reader: bufio.NewReader(socket)}
			stalled.response()
			stalled.sendAndRequireOK(`LOGIN ` + testUser + ` "` + testPassword + `"`)
			stalled.sendAndRequireOK("SELECT INBOX")
			stall(stalled, other)
			// The first byte shows that the server is writing, and the rest of the write waits.
			if _, err := stalled.reader.ReadByte(); err != nil {
				t.Fatal(err)
			}
			other.sendAndRequireOK("STATUS INBOX (MESSAGES)")
		})
	}
}

// TestIMAPSessionsAndDeliveriesShareMailboxes runs sessions that change two mailboxes beside
// deliveries, and then requires each state file to list the files of its directory.
func TestIMAPSessionsAndDeliveriesShareMailboxes(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	inbox, _ := serving.store.existing("INBOX")
	var group sync.WaitGroup
	for worker := range 6 {
		group.Go(func() {
			lines := loggedIn(t, address, encryption)
			lines.sendAndRequireOK("SELECT " + []string{"INBOX", "Trash"}[worker%2])
			randomSource := rand.New(rand.NewPCG(uint64(worker), 1))
			for range 60 {
				// A sequence number may be past the view by now, and the server then answers BAD.
				switch randomSource.IntN(9) {
				case 0:
					lines.appendMessage("INBOX", `\Seen`, testMessage)
				case 1:
					lines.command(fmt.Sprintf(`STORE %d +FLAGS (\Deleted)`, 1+randomSource.IntN(4)))
				case 2:
					lines.sendAndRequireOK("EXPUNGE")
				case 3:
					lines.sendAndRequireOK("UID FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (Subject)])")
				case 4:
					lines.sendAndRequireOK(fmt.Sprintf("UID COPY %d Trash", 1+randomSource.IntN(40)))
				case 5:
					lines.sendAndRequireOK(fmt.Sprintf("UID MOVE %d INBOX", 1+randomSource.IntN(40)))
				case 6:
					lines.sendAndRequireOK("UID SEARCH TEXT line UNDELETED")
				case 7:
					lines.sendAndRequireOK(`UID STORE 1:* -FLAGS.SILENT (\Seen)`)
				case 8:
					if _, err := inbox.deliver(strings.NewReader(testMessage), nil, time.Now()); err != nil {
						t.Error(err)
					}
				}
			}
			lines.sendAndRequireOK("LOGOUT")
		})
	}
	group.Wait()
	for _, name := range []string{"INBOX", "Trash"} {
		opened, _ := serving.store.existing(name)
		var listed []uint32
		for _, stored := range opened.state.Messages {
			listed = append(listed, stored.UID)
		}
		if uids := storedUIDs(t, opened); !slices.Equal(uids, listed) || !slices.IsSorted(listed) || len(listed) > 0 && listed[len(listed)-1] >= opened.state.NextUID {
			t.Errorf("the state of %s lists the UIDs %v before the next UID %d, and the directory holds %v", name, listed, opened.state.NextUID, uids)
		}
		reopened, err := openMailbox(opened.directory, 1)
		if err != nil || len(reopened.state.Messages) != len(listed) || reopened.state.NextUID != opened.state.NextUID {
			t.Errorf("a new process finds %d messages before the next UID %d in %s, %v", len(reopened.state.Messages), reopened.state.NextUID, name, err)
		}
	}
}

func BenchmarkIMAPMailboxOf5000Messages(b *testing.B) {
	serving, address, encryption := startIMAP(b)
	inbox, _ := serving.store.existing("INBOX")
	for uid := range uint32(5000) {
		if err := os.WriteFile(inbox.messagePath(uid+1), []byte(testMessage), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	// An opening lists each file of the directory in the state file.
	delete(serving.store.mailboxes, "INBOX")
	inbox, err := serving.store.mailbox("INBOX")
	if err != nil || len(inbox.state.Messages) != 5000 {
		b.Fatalf("the mailbox holds %d messages, %v", len(inbox.state.Messages), err)
	}
	lines := loggedIn(b, address, encryption)
	lines.sendAndRequireOK("SELECT INBOX")
	for _, command := range []string{"SELECT INBOX", "FETCH 1:* FLAGS", "UID FETCH 1:* (FLAGS RFC822.SIZE INTERNALDATE)", `STORE 2500 +FLAGS.SILENT (\Seen)`} {
		b.Run(command, func(b *testing.B) {
			// Every second STORE removes the flag that the one before it set, so each one writes the state file.
			for turn := range b.N {
				lines.sendAndRequireOK(strings.Replace(command, "+FLAGS", []string{"+FLAGS", "-FLAGS"}[turn%2], 1))
			}
		})
	}
}

// FuzzIMAPSession sends the bytes to a server after a login, on a store that holds two messages,
// and requires the server to answer every line and to end with the connection.
func FuzzIMAPSession(fuzzer *testing.F) {
	for _, seed := range []string{
		"a SELECT INBOX\r\na FETCH 1:* (FLAGS UID INTERNALDATE RFC822.SIZE ENVELOPE BODY BODYSTRUCTURE BODY[1.2.MIME]<1.2> RFC822)\r\n",
		"a EXAMINE INBOX\r\na UID SEARCH CHARSET UTF-8 OR (NOT SEEN) (SENTBEFORE 1-Jan-2026 HEADER a b 1:* UID 2:*)\r\n",
		"a SELECT INBOX\r\na UID STORE 1:* +FLAGS.SILENT (\\Deleted $a)\r\na UID EXPUNGE 2\r\na CLOSE\r\n",
		"a APPEND INBOX (\\Seen) \" 1-Jan-2026 00:00:00 +0000\" {12+}\r\nSubject: a\r\n\r\na COPY 1 Trash\r\n",
		"a SELECT INBOX\r\na MOVE 1:2 Trash\r\na UID COPY * INBOX\r\na IDLE\r\nDONE\r\na NOOP\r\n",
		"a CREATE a.b.c\r\na RENAME a x.y\r\na DELETE x.y.b.c\r\na LIST \"\" \"*%*\"\r\na LSUB x *\r\na STATUS x (MESSAGES UNSEEN)\r\n",
		"a LIST {3}\r\nabc {1+}\r\n*\r\na ID NIL\r\na ENABLE x\r\na NAMESPACE\r\na UNSELECT\r\na CHECK\r\na LOGOUT\r\n",
		"a AUTHENTICATE PLAIN\r\n*\r\na LOGIN a b\r\n",
	} {
		fuzzer.Add([]byte(seed))
	}
	passwordHash, err := hashPassword(testPassword, 1)
	if err != nil {
		fuzzer.Fatal(err)
	}
	account, err := accountOf(testUser, passwordHash)
	if err != nil {
		fuzzer.Fatal(err)
	}
	certificate, roots := testCertificate(fuzzer, net.IPv4(127, 0, 0, 1))
	fuzzer.Fuzz(func(t *testing.T, sent []byte) {
		data, err := openStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		inbox, _ := data.existing("INBOX")
		for _, content := range comparedMessages[1:] {
			if _, err := inbox.deliver(strings.NewReader(content), nil, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		serving := &imapServer{largeMessages: newLargeMessages(2), account: &account, store: data, messageBytes: messageBytes, timeout: timeout, idleTimeout: timeout, messageTimeout: timeout, connections: make(chan struct{}, 1)}
		clientEnd, serverEnd := net.Pipe()
		client := tls.Client(clientEnd, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
		ended := make(chan struct{})
		go func() {
			serving.serveConnection(tls.Server(serverEnd, &tls.Config{Certificates: []tls.Certificate{certificate}}))
			close(ended)
		}()
		answered := make(chan []byte)
		go func() {
			answers, _ := io.ReadAll(client)
			answered <- answers
		}()
		// The server reads each byte before the write returns, and the closed connection ends its next read.
		client.Write(append([]byte("a LOGIN "+testUser+" \""+testPassword+"\"\r\n"), sent...))
		clientEnd.Close()
		<-ended
		answers := <-answered
		if !bytes.HasPrefix(answers, []byte("* OK [CAPABILITY ")) {
			t.Errorf("the server greeted with %q", answers)
		}
	})
}

// TestIMAPAnswersWhatImaptestFound holds the cases in which Dovecot's imaptest found a fault.
func TestIMAPAnswersWhatImaptestFound(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines, other := loggedIn(t, address, encryption), loggedIn(t, address, encryption)
	// A bracket without its closing one is a character of an atom.
	lines.answered("SELECT !#$&'+,-.0123456789:;<=>?@^_`|[}", "NO")
	requireResponses(t, lines.sendAndRequireOK("LIST \"\" !#$&'+,-.0123456789:;<=>?@^_`|[}%*"))
	// An ID command may hold 30 fields of 1,024 bytes each (RFC 2971 section 3.3).
	lines.sendAndRequireOK("ID (" + strings.TrimSpace(strings.Repeat(`"name" "`+strings.Repeat("a", 1024)+`" `, 30)) + ")")
	// A FLAGS response names each keyword before the first message data that holds it.
	lines.appendMessage("INBOX", "", "To: first: a@example.org, B <b@example.org>;, c@example.org, \"second: one\": ;\r\nCc: empty:;, comment: (alone) ;\r\nFrom: <@route.example:d@example.org>\r\n\r\n")
	lines.sendAndRequireOK("SELECT INBOX")
	other.sendAndRequireOK("SELECT INBOX")
	requireResponses(t, lines.sendAndRequireOK("STORE 1 +FLAGS (NIL $Label)"), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft NIL $Label)`, "* 1 FETCH (UID 1 FLAGS (NIL $Label))")
	requireResponses(t, lines.sendAndRequireOK("STORE 1 +FLAGS ($Other)"), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft NIL $Label $Other)`, "* 1 FETCH (UID 1 FLAGS (NIL $Label $Other))")
	requireResponses(t, lines.sendAndRequireOK("STORE 1 -FLAGS ($Other)"), "* 1 FETCH (UID 1 FLAGS (NIL $Label))")
	requireResponses(t, other.sendAndRequireOK("NOOP"), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft NIL $Label)`, "* 1 FETCH (UID 1 FLAGS (NIL $Label))")
	// A group of addresses is an entry with its name, its members, and an entry without a name (RFC 3501 section 7.4.2).
	requireResponses(t, lines.sendAndRequireOK("FETCH 1 ENVELOPE"), `* 1 FETCH (ENVELOPE (NIL NIL ((NIL "@route.example" "d" "example.org")) ((NIL "@route.example" "d" "example.org")) ((NIL "@route.example" "d" "example.org")) ((NIL NIL "first" NIL)(NIL NIL "a" "example.org")("B" NIL "b" "example.org")(NIL NIL NIL NIL)(NIL NIL "c" "example.org")(NIL NIL "second: one" NIL)(NIL NIL NIL NIL)) ((NIL NIL "empty" NIL)(NIL NIL NIL NIL)(NIL NIL "comment" NIL)(NIL NIL NIL NIL)) NIL NIL NIL))`)
	// LOGOUT reports nothing of the mailbox after its BYE.
	other.sendAndRequireOK(`STORE 1 +FLAGS.SILENT (\Seen)`)
	requireResponses(t, lines.command("LOGOUT"), "* BYE The server closes the connection.", "OK The session has ended.")
}

// With TLS ended by a proxy, a connection arrives in plain text.
func TestIMAPWithTLSEndedByAProxyGreetsInPlainText(t *testing.T) {
	serving, _, _ := startIMAP(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go serving.serve(listener)
	socket, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	lines := &imapLines{t: t, socket: socket, reader: bufio.NewReader(socket)}
	if greeting := lines.response(); !strings.HasPrefix(greeting, "* OK [CAPABILITY IMAP4rev1 ") {
		t.Fatalf("the server greeted with %q", greeting)
	}
	lines.sendAndRequireOK(`LOGIN ` + testUser + ` "` + testPassword + `"`)
}
