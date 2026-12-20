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
