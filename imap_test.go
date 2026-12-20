package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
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

// startIMAP serves a new store over IMAP on a loopback port for the test's user. It returns the
// server, the listener's address, and a client's TLS settings that trust the certificate alone.
func startIMAP(t *testing.T) (*imapServer, string, *tls.Config) {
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
	serving := &imapServer{account: &account, store: data, messageBytes: messageBytes, timeout: timeout, idleTimeout: imapIdleTimeout,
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

const testMessage = "From: Someone <someone@example.com>\r\nTo: me@example.org\r\nSubject: a test\r\nDate: Wed, 04 Mar 2026 05:06:07 +0100\r\nMessage-ID: <1@example.com>\r\n\r\nA line of text.\r\n"

// appendMessage stores the message in the mailbox with the flags through APPEND.
func (l *imapLines) appendMessage(mailboxName, flags, content string) {
	l.t.Helper()
	l.succeed(fmt.Sprintf("APPEND %s (%s) {%d+}\r\n%s", mailboxName, flags, len(content), content))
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
	expect(t, lines.succeed("CAPABILITY"), "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ NAMESPACE UIDPLUS UNSELECT CHILDREN SPECIAL-USE ID ENABLE")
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

func TestIMAPLiteralsStayWithinTheCommandBytes(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	// A client that waits for the continuation request has sent nothing after the refusal.
	expect(t, lines.command(fmt.Sprintf("LIST {%d}", commandBytes)), "NO [TOOBIG] The command is larger than this server takes.")
	expect(t, lines.command(fmt.Sprintf("APPEND INBOX {%d}", commandBytes+messageBytes)), "NO [TOOBIG] The command is larger than this server takes.")
	lines.succeed("NOOP")
	lines.succeed(fmt.Sprintf("LIST {%d+}\r\n%s \"*\"", commandBytes-100, strings.Repeat("a", commandBytes-100)))
	message := "Subject: a large message\r\n\r\n" + strings.Repeat("a", messageBytes)
	lines.succeed(fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(message), message))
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
	expect(t, lines.command(fmt.Sprintf("LOGIN %s {%d+}\r\n%s", testUser, len(password), password)), "NO [AUTHENTICATIONFAILED] The login failed.")
	lines.answered("STATUS INBOX (MESSAGES)", "BAD")
	lines.succeed(`LOGIN ` + testUser + ` "` + testPassword + `"`)
	// A marker inside a quoted string still announces a literal, and the command is outside the grammar.
	expect(t, lines.command("CREATE \"a {4+}\r\nt9 x"), "BAD The command's arguments are outside of its grammar.")
	expect(t, lines.succeed(`LIST "" "a*"`))
	// The message holds a line that is a command, and the mailbox takes it as a part of the message.
	message := "Subject: a\r\n\r\nt7 DELETE Trash\r\n"
	lines.succeed(fmt.Sprintf("APPEND INBOX {%d+}\r\n%s", len(message), message))
	expect(t, lines.succeed(`LIST "" Trash`), `* LIST (\HasNoChildren \Trash) "." "Trash"`)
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

func TestIMAPListsMailboxesByPattern(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	expect(t, lines.succeed("NAMESPACE"), `* NAMESPACE (("" ".")) NIL NIL`)
	for _, name := range []string{"Lists.Go.Announce", `"Lists.Other One"`, "Listless"} {
		lines.succeed("CREATE " + name)
	}
	all := []string{
		`* LIST (\HasNoChildren \Archive) "." "Archive"`, `* LIST (\HasNoChildren \Drafts) "." "Drafts"`, `* LIST (\HasNoChildren) "." "INBOX"`, `* LIST (\HasNoChildren \Junk) "." "Junk"`,
		`* LIST (\HasNoChildren) "." "Listless"`, `* LIST (\HasChildren) "." "Lists"`, `* LIST (\HasChildren) "." "Lists.Go"`, `* LIST (\HasNoChildren) "." "Lists.Go.Announce"`,
		`* LIST (\HasNoChildren) "." "Lists.Other One"`, `* LIST (\HasNoChildren \Sent) "." "Sent"`, `* LIST (\HasNoChildren \Trash) "." "Trash"`,
	}
	expect(t, lines.succeed(`LIST "" "*"`), all...)
	expect(t, lines.succeed(`LIST "" *`), all...)
	expect(t, lines.succeed(`LIST (SUBSCRIBED) "" "*" RETURN (CHILDREN SPECIAL-USE)`), all...)
	expect(t, lines.succeed(`LSUB "" "*"`), strings.Split(strings.ReplaceAll(strings.Join(all, "\n"), "* LIST", "* LSUB"), "\n")...)
	expect(t, lines.succeed(`LIST "" ""`), `* LIST (\Noselect) "." ""`)
	expect(t, lines.succeed(`LIST "" "%"`), all[0], all[1], all[2], all[3], all[4], all[5], all[9], all[10])
	expect(t, lines.succeed(`LIST "" "Lists.%"`), all[6], all[8])
	expect(t, lines.succeed(`LIST "Lists." "%"`), all[6], all[8])
	expect(t, lines.succeed(`LIST "Lists." "*"`), all[6], all[7], all[8])
	expect(t, lines.succeed(`LIST "" "List%"`), all[4], all[5])
	expect(t, lines.succeed(`LIST "" "*.%nn*"`), all[7])
	expect(t, lines.succeed(`LIST "" inbox`), all[2])
	expect(t, lines.succeed(`LIST "" "lists"`))
	expect(t, lines.succeed(`LIST "" "(a|b)[c]+\\"`))
	expect(t, lines.succeed(`LIST (SPECIAL-USE) "" "*"`), all[0], all[1], all[3], all[9], all[10])
	expect(t, lines.succeed(`SUBSCRIBE Lists`))
	expect(t, lines.succeed(`UNSUBSCRIBE Lists`))
	lines.answered(`LIST ""`, "BAD")
	lines.answered(`LIST "" ("*")`, "BAD")
}

func TestIMAPMailboxNamesStayInsideTheDataDirectory(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	before := fileNames(t, serving.store.directory)
	literal := func(name string) string { return fmt.Sprintf("{%d+}\r\n%s", len(name), name) }
	for _, name := range []string{
		"..", ".", "../outside", "a/b", `"a\\b"`, "/tmp/outside", ".hidden", ".imaild.json", "a..b", ".a", "queue", `"a*"`, `"a%"`, `""`, "INBOX", "inbox", "Trash",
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
	lines.succeed("CREATE " + strings.Repeat("a", 255))
	lines.succeed(`CREATE "a b!#$&'()+,-:;<=>?@[]^_{|}~` + "`" + `"`)
	expect(t, lines.succeed(`LIST "" "a b*"`), `* LIST (\HasNoChildren) "." "a b!#$&'()+,-:;<=>?@[]^_{|}~`+"`"+`"`)
}

func TestIMAPCreatesRenamesAndDeletesMailboxes(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	lines.succeed("CREATE Projects.Mail.")
	lines.answered("CREATE Projects", "NO")
	lines.answered("CREATE projects.Mail", "OK")
	below, _ := serving.store.existing("Projects.Mail")
	if _, err := below.deliver(strings.NewReader(testMessage), []string{`\Seen`}, time.Now()); err != nil {
		t.Fatal(err)
	}
	expect(t, lines.succeed("STATUS Projects.Mail (MESSAGES UIDNEXT UNSEEN RECENT DELETED SIZE)"), fmt.Sprintf(`* STATUS "Projects.Mail" (MESSAGES 1 UIDNEXT 2 UNSEEN 0 RECENT 0 DELETED 0 SIZE %d)`, len(testMessage)))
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
	lines.succeed("RENAME Projects Work.Current")
	expect(t, lines.succeed(`LIST "" "*o*"`), `* LIST (\HasChildren) "." "Work"`, `* LIST (\HasChildren) "." "Work.Current"`, `* LIST (\HasNoChildren) "." "Work.Current.Mail"`, `* LIST (\HasChildren) "." "projects"`, `* LIST (\HasNoChildren) "." "projects.Mail"`)
	expect(t, lines.succeed("STATUS Work.Current.Mail (MESSAGES UIDNEXT)"), `* STATUS "Work.Current.Mail" (MESSAGES 1 UIDNEXT 2)`)
	if content, err := os.ReadFile(filepath.Join(serving.store.directory, "Work.Current.Mail", "1")); err != nil || string(content) != testMessage {
		t.Errorf("the renamed mailbox's file holds %q, %v", content, err)
	}
	for _, name := range []string{"Work.Current.Mail", "Work.Current", "Work", "projects.Mail", "projects", "Trash"} {
		lines.succeed("DELETE " + name)
	}
	if names := fileNames(t, serving.store.directory); !slices.Equal(names, []string{"Archive", "Drafts", "INBOX", "Junk", "Sent"}) {
		t.Errorf("the data directory holds %v", names)
	}
	// A mailbox that takes a deleted one's name takes another UIDVALIDITY.
	lines.succeed("CREATE Again")
	first := lines.succeed("STATUS Again (UIDVALIDITY)")
	lines.succeed("DELETE Again")
	lines.succeed("CREATE Again")
	if second := lines.succeed("STATUS Again (UIDVALIDITY)"); second[0] == first[0] {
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
	expect(t, lines.command("SELECT inbox"), selection("OK [READ-WRITE] The mailbox is selected.")...)
	expect(t, lines.command("EXAMINE INBOX"), selection("OK [READ-ONLY] The mailbox is selected for reading.")...)
	lines.answered("STORE 1 +FLAGS (\\Deleted)", "NO")
	lines.answered("EXPUNGE", "NO")
	lines.succeed("CLOSE")
	lines.answered("FETCH 1 FLAGS", "BAD")
	lines.answered("CLOSE", "BAD")
	// A failed SELECT leaves no mailbox selected.
	lines.succeed("SELECT INBOX")
	lines.answered("SELECT Absent", "NO")
	lines.answered("FETCH 1 FLAGS", "BAD")
	lines.succeed("SELECT INBOX")
	lines.succeed("UNSELECT")
	lines.answered("UNSELECT", "BAD")
	lines.succeed("SELECT Trash")
	expect(t, lines.succeed("CHECK"))
}

func TestIMAPFetchReturnsEachItem(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for index := range 4 {
		lines.succeed(fmt.Sprintf("APPEND INBOX (%s) \"%2d-Mar-2026 05:06:07 +0100\" {%d+}\r\n%s", []string{`\Seen`, "", "$Label", `\Draft \Seen`}[index], index+1, len(testMessage), testMessage))
	}
	lines.succeed("SELECT INBOX")
	lines.succeed(`UID STORE 2 +FLAGS.SILENT (\Deleted)`)
	lines.succeed("EXPUNGE")
	expect(t, lines.succeed("FETCH 1:* (UID FLAGS)"), `* 1 FETCH (UID 1 FLAGS (\Seen))`, "* 2 FETCH (UID 3 FLAGS ($Label))", `* 3 FETCH (UID 4 FLAGS (\Draft \Seen))`)
	expect(t, lines.succeed("FETCH 3:2 UID"), "* 2 FETCH (UID 3)", "* 3 FETCH (UID 4)")
	expect(t, lines.succeed("FETCH *,1 UID"), "* 1 FETCH (UID 1)", "* 3 FETCH (UID 4)")
	expect(t, lines.succeed("UID FETCH 2:3 FLAGS"), "* 2 FETCH (UID 3 FLAGS ($Label))")
	expect(t, lines.succeed("UID FETCH 9:* (FLAGS UID)"), `* 3 FETCH (UID 4 FLAGS (\Draft \Seen))`)
	expect(t, lines.succeed("UID FETCH 2 FLAGS"))
	expect(t, lines.succeed("FETCH 2 FAST"), fmt.Sprintf(`* 2 FETCH (FLAGS ($Label) INTERNALDATE "03-Mar-2026 05:06:07 +0100" RFC822.SIZE %d)`, len(testMessage)))
	envelope := `ENVELOPE ("Wed, 04 Mar 2026 05:06:07 +0100" "a test" (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) ((NIL NIL "me" "example.org")) NIL NIL NIL "<1@example.com>")`
	expect(t, lines.succeed("FETCH 1 ALL"), fmt.Sprintf(`* 1 FETCH (FLAGS (\Seen) INTERNALDATE "01-Mar-2026 05:06:07 +0100" RFC822.SIZE %d %s)`, len(testMessage), envelope))
	expect(t, lines.succeed("FETCH 1 FULL"), fmt.Sprintf(`* 1 FETCH (FLAGS (\Seen) INTERNALDATE "01-Mar-2026 05:06:07 +0100" RFC822.SIZE %d %s BODY ("text" "plain" NIL NIL NIL "7BIT" 17 1))`, len(testMessage), envelope))
	expect(t, lines.succeed("FETCH 1 BODYSTRUCTURE"), `* 1 FETCH (BODYSTRUCTURE ("text" "plain" NIL NIL NIL "7BIT" 17 1 NIL NIL NIL NIL))`)
	header, text, _ := strings.Cut(testMessage, "\r\n\r\n")
	header += "\r\n\r\n"
	literal := func(content string) string { return fmt.Sprintf("{%d}\r\n%s", len(content), content) }
	expect(t, lines.succeed("FETCH 1 (BODY.PEEK[] BODY.PEEK[HEADER] BODY.PEEK[TEXT] BODY.PEEK[1] BODY.PEEK[1.MIME] BODY.PEEK[2])"),
		"* 1 FETCH (BODY[] "+literal(testMessage)+" BODY[HEADER] "+literal(header)+" BODY[TEXT] "+literal(text)+" BODY[1] "+literal(text)+" BODY[1.MIME] "+literal(header)+" BODY[2] {0}\r\n)")
	expect(t, lines.succeed("FETCH 1 (RFC822.HEADER body.peek[header.fields (subject DATE)] BODY.PEEK[HEADER.FIELDS.NOT (From To Subject Date)])"),
		"* 1 FETCH (RFC822.HEADER "+literal(header)+" BODY[header.fields (subject DATE)] "+literal("Subject: a test\r\nDate: Wed, 04 Mar 2026 05:06:07 +0100\r\n\r\n")+" BODY[HEADER.FIELDS.NOT (From To Subject Date)] "+literal("Message-ID: <1@example.com>\r\n\r\n")+")")
	expect(t, lines.succeed("FETCH 1 (BODY.PEEK[]<0.4> BODY.PEEK[TEXT]<2.6> BODY.PEEK[TEXT]<10.100> BODY.PEEK[TEXT]<100.5> BODY.PEEK[TEXT]<9223372036854775807.9223372036854775807> BODY.PEEK[TEXT]<1.9223372036854775807>)"),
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
	expect(t, lines.succeed("UID FETCH 100:200,4294967295 FLAGS"))
}

func TestIMAPFetchOfASectionSetsTheSeenFlag(t *testing.T) {
	_, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	lines.appendMessage("INBOX", "", testMessage)
	lines.succeed("EXAMINE INBOX")
	lines.succeed("FETCH 1 BODY[]")
	lines.succeed("SELECT INBOX")
	for _, peeking := range []string{"BODY.PEEK[]", "RFC822.HEADER", "ENVELOPE", "BODYSTRUCTURE", "RFC822.SIZE"} {
		if responses := lines.succeed("FETCH 1 " + peeking); len(responses) != 1 {
			t.Errorf("the fetch of %s got %q", peeking, responses)
		}
	}
	expect(t, lines.succeed("FETCH 1 FLAGS"), "* 1 FETCH (FLAGS ())")
	if responses := lines.succeed("FETCH 1 RFC822.TEXT"); len(responses) != 2 || responses[1] != `* 1 FETCH (UID 1 FLAGS (\Seen))` {
		t.Errorf("the first fetch of the text got %q", responses)
	}
	if responses := lines.succeed("FETCH 1 (BODY[1] RFC822)"); len(responses) != 1 {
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
	lines.succeed("SELECT INBOX")
	responses := lines.succeed("FETCH 1:* (ENVELOPE BODY BODYSTRUCTURE BODY.PEEK[] BODY.PEEK[HEADER] BODY.PEEK[TEXT] BODY.PEEK[1] BODY.PEEK[1.MIME] BODY.PEEK[1.1.1.1] BODY.PEEK[1.HEADER] BODY.PEEK[1.TEXT] BODY.PEEK[HEADER.FIELDS (From)])")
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
}

func TestIMAPStoreChangesFlags(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for range 3 {
		lines.appendMessage("INBOX", "", testMessage)
	}
	lines.succeed("SELECT INBOX")
	expect(t, lines.succeed(`STORE 1:2 +FLAGS (\Seen $Label)`), `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft $Label)`, `* 1 FETCH (UID 1 FLAGS (\Seen $Label))`, `* 2 FETCH (UID 2 FLAGS (\Seen $Label))`)
	expect(t, lines.succeed(`STORE 2 +FLAGS \seen \FLAGGED $label`), `* 2 FETCH (UID 2 FLAGS (\Seen $Label \Flagged))`)
	expect(t, lines.succeed(`STORE 2 -FLAGS (\Seen $LABEL \Draft)`), `* 2 FETCH (UID 2 FLAGS (\Flagged))`)
	expect(t, lines.succeed(`UID STORE 3 FLAGS (\Answered \Deleted)`), `* 3 FETCH (UID 3 FLAGS (\Answered \Deleted))`)
	expect(t, lines.succeed(`STORE 3 FLAGS ()`), `* 3 FETCH (UID 3 FLAGS ())`)
	expect(t, lines.succeed(`STORE 3 FLAGS.SILENT (\Draft)`))
	expect(t, lines.succeed(`STORE 3 +flags.silent (\Draft)`))
	expect(t, lines.succeed(`UID STORE 7 +FLAGS (\Seen)`))
	expect(t, lines.succeed("FETCH 1:* FLAGS"), `* 1 FETCH (FLAGS (\Seen $Label))`, `* 2 FETCH (FLAGS (\Flagged))`, `* 3 FETCH (FLAGS (\Draft))`)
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
	lines.succeed("STORE 2 FLAGS.SILENT (" + keywords[1:] + ")")
	lines.answered("STORE 2 +FLAGS.SILENT (another)", "NO")
	lines.answered("STORE 1 FLAGS.SILENT (another"+keywords+")", "NO")
	expect(t, lines.succeed("FETCH 1 FLAGS"), `* 1 FETCH (FLAGS (\Seen $Label))`)
}

func TestIMAPExpungeRemovesDeletedMessages(t *testing.T) {
	serving, address, encryption := startIMAP(t)
	lines := loggedIn(t, address, encryption)
	for range 6 {
		lines.appendMessage("INBOX", "", testMessage)
	}
	inbox, _ := serving.store.existing("INBOX")
	lines.succeed("SELECT INBOX")
	lines.succeed(`STORE 2,4:6 +FLAGS.SILENT (\Deleted)`)
	expect(t, lines.succeed("UID EXPUNGE 4:5,9"), "* 4 EXPUNGE", "* 4 EXPUNGE")
	expect(t, lines.succeed("UID EXPUNGE 1"))
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{1, 2, 3, 6}) {
		t.Errorf("after UID EXPUNGE the mailbox holds the UIDs %v", uids)
	}
	expect(t, lines.succeed("EXPUNGE"), "* 2 EXPUNGE", "* 3 EXPUNGE")
	expect(t, lines.succeed("EXPUNGE"))
	lines.answered("EXPUNGE 1", "BAD")
	lines.answered("UID EXPUNGE a", "BAD")
	lines.succeed(`STORE 1 +FLAGS.SILENT (\Deleted)`)
	lines.succeed("EXAMINE INBOX")
	lines.succeed("CLOSE")
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{1, 3}) {
		t.Errorf("after CLOSE of a mailbox selected for reading it holds the UIDs %v", uids)
	}
	lines.succeed("SELECT INBOX")
	lines.succeed("UNSELECT")
	lines.succeed("SELECT INBOX")
	lines.succeed("CLOSE")
	if uids := storedUIDs(t, inbox); !slices.Equal(uids, []uint32{3}) {
		t.Errorf("after CLOSE the mailbox holds the UIDs %v", uids)
	}
	expect(t, lines.succeed("STATUS INBOX (MESSAGES UIDNEXT)"), `* STATUS "INBOX" (MESSAGES 1 UIDNEXT 7)`)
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
	expect(t, lines.command("APPEND INBOX "+message), appended(1))
	expect(t, lines.command(`APPEND inbox (\Seen $Label) `+message), appended(2))
	expect(t, lines.command(`APPEND INBOX " 4-Mar-2026 05:06:07 -0800" `+message), appended(3))
	expect(t, lines.command(`APPEND INBOX () "14-Mar-2026 05:06:07 +0000" `+message), appended(4))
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
	lines.succeed("SELECT INBOX")
	literal := fmt.Sprintf("BODY[] {%d}\r\n%s)", len(testMessage), testMessage)
	expect(t, lines.succeed("FETCH 3:4 (FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])"),
		fmt.Sprintf(`* 3 FETCH (FLAGS () INTERNALDATE "04-Mar-2026 05:06:07 -0800" RFC822.SIZE %d %s`, len(testMessage), literal),
		fmt.Sprintf(`* 4 FETCH (FLAGS () INTERNALDATE "14-Mar-2026 05:06:07 +0000" RFC822.SIZE %d %s`, len(testMessage), literal))
	expect(t, lines.succeed("FETCH 2,5 (FLAGS BODY.PEEK[])"), `* 2 FETCH (FLAGS (\Seen $Label) `+literal, "* 5 FETCH (FLAGS () "+literal)
	inbox.mutex.Lock()
	defer inbox.mutex.Unlock()
	if received := inbox.state.Messages[0].InternalDate; received.Before(before) || received.After(time.Now()) {
		t.Errorf("the message without a date has the internal date %v", received)
	}
}
