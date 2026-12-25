package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// commandBytes is the number of bytes that the lines and the literals of one command may hold
// together.
const commandBytes = 65536

// loginCommands is the number of commands that a connection may send before its login, and
// loginAttempts is the number of failed logins that end a connection.
const (
	loginCommands = 30
	loginAttempts = 3
)

// flagLimit is the number of flags that one message may carry.
const flagLimit = 100

// commandsBeforeLogin lists the commands that a client may send before its login.
var commandsBeforeLogin = []string{"CAPABILITY", "NOOP", "LOGOUT", "ID", "LOGIN", "AUTHENTICATE"}

// imapCapabilities lists what the server tells a client that it speaks.
const imapCapabilities = "IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ IDLE NAMESPACE UIDPLUS MOVE UNSELECT CHILDREN SPECIAL-USE ID ENABLE"

// literalMarker matches the end of a line that announces a literal. The first group is the
// literal's size, and the second holds the plus sign of a literal that skips the continuation
// request (RFC 7888).
var literalMarker = regexp.MustCompile(`\{([0-9]+)(\+?)\}$`)

// systemFlags lists the flags that RFC 3501 defines and that a client may set.
var systemFlags = []string{`\Answered`, `\Flagged`, `\Deleted`, `\Seen`, `\Draft`}

// hasFlag tells whether the flags hold the flag, whatever the letters' case.
func hasFlag(flags []string, flag string) bool {
	return slices.ContainsFunc(flags, func(held string) bool { return strings.EqualFold(held, flag) })
}

// holdsBelow tells whether one of the names is a mailbox below the name.
func holdsBelow(names []string, name string) bool {
	return slices.ContainsFunc(names, func(other string) bool { return strings.HasPrefix(other, name+".") })
}

// withUpperCaseInbox returns the name with a leading INBOX in upper case, whatever case the client wrote.
func withUpperCaseInbox(name string) string {
	if len(name) >= 5 && strings.EqualFold(name[:5], "INBOX") && (len(name) == 5 || name[5] == '.') {
		return "INBOX" + name[5:]
	}
	return name
}

// storedName returns the name as the store spells it, and whether a mailbox may carry the name
// under the rule of docs/imap.md.
func storedName(name string) (string, bool) {
	name = withUpperCaseInbox(name)
	valid := name != queueName && len(name) <= 255 && !slices.Contains(strings.Split(name, "."), "")
	for _, character := range []byte(name) {
		valid = valid && character >= ' ' && character <= '~' && strings.IndexByte(`/\*%`, character) < 0
	}
	return name, valid
}

// An imapServer serves IMAP4rev1 (RFC 3501) for the account's mailboxes on a listener that speaks
// TLS from the first byte, or for a proxy that ends TLS. timeout bounds the wait for a command before the login, for the rest of
// a command, and for a write. idleTimeout bounds the wait for a command after the login.
type imapServer struct {
	account        *account
	store          *store
	filter         *spamFilter
	messageBytes   int64
	timeout        time.Duration
	idleTimeout    time.Duration
	messageTimeout time.Duration
	loginPause     time.Duration
	connections    chan struct{}
	largeMessages  *largeMessages
}

func (imapService *imapServer) serve(listener net.Listener) error {
	for {
		socket, err := listener.Accept()
		if err != nil {
			return err
		}
		go imapService.serveConnection(socket)
	}
}

// A viewedMessage is a message as a session has told its client: the sequence numbers of a
// session are the places in its list of these. changes is the mailbox's count of changes when
// the session last told the client the flags.
type viewedMessage struct {
	uid     uint32
	changes uint64
}

// A fetchItem is one data item of a FETCH command. name is the item's name in upper case, or
// "BODY[" for a section of the message, which the response gives under the label.
type fetchItem struct {
	name, label, section string
	peek, partial        bool
	first, count         int64
}

// serveConnection speaks IMAP with one client until either side ends the connection. The capacity
// of connections is the number of clients that the server speaks with at a time.
func (imapService *imapServer) serveConnection(socket net.Conn) {
	defer socket.Close()
	// The writer's buffer writes to the socket whenever it fills, so the socket sets each write's deadline.
	reader, writer := bufio.NewReaderSize(socket, commandBytes), bufio.NewWriter(timedConnection{socket, imapService.timeout})
	flush := func() bool { return writer.Flush() == nil }
	defer flush()
	// untagged writes to responses, which is memory while the session holds a mailbox's lock.
	var responses io.Writer = writer
	untagged := func(format string, values ...any) {
		fmt.Fprintf(responses, "* "+format+"\r\n", values...)
	}
	socket.SetDeadline(time.Now().Add(imapService.timeout))
	if encrypted, fromFirstByte := socket.(*tls.Conn); fromFirstByte && encrypted.Handshake() != nil {
		return
	}
	select {
	case imapService.connections <- struct{}{}:
		defer func() { <-imapService.connections }()
	default:
		untagged("BYE The server speaks with as many clients as it takes at a time.")
		return
	}
	// readLine returns the client's next line without its CRLF, or false after its answer to a line
	// that the wait or commandBytes cuts short or that holds a NUL or a CR or LF outside of its CRLF.
	readLine := func(wait time.Duration) (string, bool) {
		socket.SetReadDeadline(time.Now().Add(wait))
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			untagged("BYE The connection stayed idle for the server's timeout.")
		case errors.Is(err, bufio.ErrBufferFull):
			untagged("BYE A line must stay within %d bytes.", commandBytes)
		case err != nil:
		case !bytes.HasSuffix(line, []byte("\r\n")) || bytes.ContainsAny(line[:len(line)-2], "\r\x00"):
			untagged("BYE A line must end with CRLF and hold no other CR and no NUL.")
		default:
			return string(line[:len(line)-2]), true
		}
		return "", false
	}

	// selected is the mailbox that the client has selected, view lists its messages as the client
	// knows them, and nextUID is the UID above every message that the view has held. watcher is
	// the session's channel among the mailbox's watchers.
	var selected *mailbox
	var view []viewedMessage
	var nextUID uint32
	readOnly := false
	watcher := make(chan struct{}, 1)
	// isNamed tells whether the mailbox is the store's mailbox of the name. It locks the store,
	// which DELETE and RENAME lock before a mailbox, so its caller holds no mailbox's lock.
	isNamed := func(candidate *mailbox, name string) bool {
		held, found := imapService.store.existing(name)
		return found && candidate == held
	}
	// trainByFlags trains the filter on each message of the selected mailbox whose UID names the
	// flags before a change and after it, as docs/spam-filter.md states.
	trainByFlags := func(changes map[uint32][2][]string) {
		trainedAs := map[string]string{}
		for uid, flags := range changes {
			flagAdded := func(flag string) bool { return hasFlag(flags[1], flag) && !hasFlag(flags[0], flag) }
			switch {
			case flagAdded("$Junk"):
				trainedAs[selected.messagePath(uid)] = "spam"
			case flagAdded("$NotJunk") && !hasFlag(flags[1], "$Junk"):
				trainedAs[selected.messagePath(uid)] = "ham"
			case flagAdded(`\Seen`) && isNamed(selected, "INBOX"):
				trainedAs[selected.messagePath(uid)] = "read"
			}
		}
		imapService.filter.train(trainedAs)
	}
	deselect := func() {
		if selected != nil {
			selected.stateMutex.Lock()
			delete(selected.watchers, watcher)
			selected.stateMutex.Unlock()
			selected, view = nil, nil
		}
	}
	defer deselect()
	// announced lists the flags that the client has seen in a FLAGS response for the selected
	// mailbox, and announce sends a new response before the first message data with another keyword.
	var announced []string
	announce := func(flags []string) {
		known := len(announced)
		for _, flag := range flags {
			if !hasFlag(announced, flag) {
				announced = append(announced, flag)
			}
		}
		if len(announced) > known {
			untagged("FLAGS (%s)", strings.Join(announced, " "))
		}
	}
	reportFlags := func(position int, stored storedMessage) {
		announce(stored.Flags)
		untagged("%d FETCH (UID %d FLAGS (%s))", position+1, stored.UID, strings.Join(stored.Flags, " "))
	}
	// underSelectedLock runs locked while it holds the selected mailbox's lock, and writes the untagged
	// responses of locked after the release, so other sessions take the lock while a slow client reads.
	underSelectedLock := func(locked func()) {
		var composed bytes.Buffer
		responses = &composed
		selected.stateMutex.Lock()
		locked()
		selected.stateMutex.Unlock()
		responses = writer
		writer.Write(composed.Bytes())
	}
	// report tells the client what has changed in the selected mailbox since the view's last
	// state: the flags that changed, the messages that arrived, and, where expunges is true, the
	// messages that are gone.
	report := func(expunges bool) {
		underSelectedLock(func() {
			kept := view[:0]
			for _, viewed := range view {
				index, found := selected.find(viewed.uid)
				if !found && expunges {
					untagged("%d EXPUNGE", len(kept)+1)
					continue
				}
				if found && selected.state.Messages[index].changes != viewed.changes {
					viewed.changes = selected.state.Messages[index].changes
					reportFlags(len(kept), selected.state.Messages[index])
				}
				kept = append(kept, viewed)
			}
			arrived, _ := selected.find(nextUID)
			for _, stored := range selected.state.Messages[arrived:] {
				kept = append(kept, viewedMessage{stored.UID, stored.changes})
			}
			if arrived < len(selected.state.Messages) {
				untagged("%d EXISTS", len(kept))
			}
			view, nextUID = kept, max(nextUID, selected.state.NextUID)
		})
	}
	// remove saves the state of the selected mailbox only where it removed a message.
	remove := func(removable func(storedMessage) bool) error {
		selected.stateMutex.Lock()
		defer selected.stateMutex.Unlock()
		kept := slices.DeleteFunc(slices.Clone(selected.state.Messages), removable)
		if len(kept) == len(selected.state.Messages) {
			return nil
		}
		for _, stored := range selected.state.Messages {
			if removable(stored) {
				if err := os.Remove(selected.messagePath(stored.UID)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
		selected.state.Messages = kept
		return selected.saveState()
	}
	// positions returns the places in the view of the messages that the set names, by UID or by
	// sequence number, and false for a sequence number that the view lacks.
	positions := func(set []numberRange, byUID bool) ([]int, bool) {
		var named []int
		for position, viewed := range view {
			number, largest := uint32(position+1), uint32(len(view))
			if byUID {
				number, largest = viewed.uid, view[len(view)-1].uid
			}
			if inSet(set, number, largest) {
				named = append(named, position)
			}
		}
		return named, byUID || !slices.ContainsFunc(set, func(element numberRange) bool {
			return len(view) == 0 || int(element.first) > len(view) || int(element.last) > len(view)
		})
	}
	// storableFlags returns the flags that the arguments name, the system flags in the case of RFC
	// 3501, and false for a flag that a client cannot set.
	storableFlags := func(given []argument) ([]string, bool) {
		flags := []string{}
		for _, flag := range given {
			name := flag.text
			if system := slices.IndexFunc(systemFlags, func(system string) bool { return strings.EqualFold(system, name) }); system >= 0 {
				name = systemFlags[system]
			} else if flag.isString || flag.list != nil || name == "" || strings.ContainsAny(name, `\[]`) {
				return nil, false
			}
			if !hasFlag(flags, name) {
				flags = append(flags, name)
			}
		}
		return flags, true
	}

	large := largeCount{bound: imapService.largeMessages}
	defer large.end()
	authenticated, ending := false, false
	failedLogins, commands := 0, 0
	untagged("OK [CAPABILITY %s] solomail is ready.", imapCapabilities)
commands:
	for !ending && flush() {
		wait := imapService.timeout
		if authenticated {
			wait = imapService.idleTimeout
		}
		large.end()
		line, complete := readLine(wait)
		if !complete {
			return
		}
		if commands++; !authenticated && commands > loginCommands {
			untagged("BYE The connection sent more commands than this server takes before a login.")
			return
		}
		lines, literals := []string{line}, []string(nil)
		budget := int64(commandBytes - len(line))
		words := strings.Fields(line)
		if authenticated && len(words) > 1 && strings.EqualFold(words[1], "APPEND") {
			budget += imapService.messageBytes
		}
		for marker := literalMarker.FindStringSubmatch(line); marker != nil; marker = literalMarker.FindStringSubmatch(line) {
			size, err := strconv.ParseInt(marker[1], 10, 64)
			if err != nil || size > budget {
				// A client that waits for the continuation request sends nothing after a refusal. The
				// bytes of any other literal would arrive as commands, so the connection ends.
				if marker[2] == "" && len(words) > 0 {
					fmt.Fprintf(writer, "%s NO [TOOBIG] The command is larger than this server takes.\r\n", words[0])
					continue commands
				}
				untagged("BYE The command is larger than this server takes.")
				return
			}
			if size > largeMessageBytes && !large.begin() {
				// The bytes of a literal that skips the continuation request are on their way, so the
				// session reads past them and past the line that ends the command.
				if marker[2] != "" {
					socket.SetReadDeadline(time.Now().Add(imapService.messageTimeout))
					if _, err := io.CopyN(io.Discard, reader, size); err != nil {
						return
					}
					if line, complete = readLine(imapService.timeout); !complete {
						return
					}
					if literalMarker.MatchString(line) {
						untagged("BYE The server holds as many large messages as it takes at a time.")
						return
					}
				}
				fmt.Fprintf(writer, "%s NO [UNAVAILABLE] The server holds as many large messages as it takes at a time.\r\n", words[0])
				continue commands
			}
			if marker[2] == "" {
				fmt.Fprint(writer, "+ Send the literal.\r\n")
				if !flush() {
					return
				}
			}
			literal := make([]byte, size)
			socket.SetReadDeadline(time.Now().Add(imapService.messageTimeout))
			if _, err := io.ReadFull(reader, literal); err != nil {
				return
			}
			if line, complete = readLine(imapService.timeout); !complete {
				return
			}
			if budget -= size + int64(len(line)); budget < 0 {
				untagged("BYE The command is larger than this server takes.")
				return
			}
			lines, literals = append(lines, line), append(literals, string(literal))
		}
		tag, verb, arguments, wellFormed := parseCommand(lines, literals)
		if tag == "" {
			untagged("BAD A command begins with a tag and a name.")
			continue
		}
		byUID := strings.HasPrefix(verb, "UID ")
		// answer ends the command. Before it, a client with a selected mailbox learns what has changed there.
		answer := func(status, text string) {
			if selected != nil {
				report(byUID || !slices.Contains([]string{"FETCH", "STORE", "SEARCH"}, verb))
			}
			fmt.Fprintf(writer, "%s %s %s\r\n", tag, status, text)
		}
		// texts returns the text of each argument where the command has that many arguments, each an atom or a string.
		texts := func(count int) ([]string, bool) {
			var each []string
			for _, item := range arguments {
				each = append(each, item.text)
			}
			return each, len(arguments) == count && !slices.ContainsFunc(arguments, func(item argument) bool { return item.list != nil })
		}
		outsideGrammar := func() {
			answer("BAD", "The command's arguments are outside of its grammar.")
		}
		// login answers a login with the name and the password. Each failure waits for loginPause
		// before its answer.
		login := func(user, password string) {
			if imapService.account.authenticates(user, password) {
				authenticated = true
				answer("OK", "[CAPABILITY "+imapCapabilities+"] The login succeeded.")
				return
			}
			time.Sleep(imapService.loginPause)
			answer("NO", "[AUTHENTICATIONFAILED] The login failed.")
			if failedLogins++; failedLogins == loginAttempts {
				untagged("BYE The connection has failed as many logins as this server takes.")
				ending = true
			}
		}
		switch {
		case !wellFormed:
			outsideGrammar()
			continue
		case !authenticated && !slices.Contains(commandsBeforeLogin, verb):
			answer("BAD", "Before the login this server takes "+strings.Join(commandsBeforeLogin, ", ")+".")
			continue
		case selected == nil && slices.Contains([]string{"CHECK", "CLOSE", "UNSELECT", "EXPUNGE", "UID EXPUNGE", "SEARCH", "UID SEARCH", "FETCH", "UID FETCH", "STORE", "UID STORE", "COPY", "UID COPY", "MOVE", "UID MOVE"}, verb):
			answer("BAD", "The command works on a selected mailbox.")
			continue
		}
		switch verb {
		case "CAPABILITY":
			untagged("CAPABILITY %s", imapCapabilities)
			answer("OK", "These are the server's capabilities.")
		case "NOOP", "CHECK", "SUBSCRIBE", "UNSUBSCRIBE":
			answer("OK", "The server did nothing.")
		case "ID":
			untagged(`ID ("name" "solomail")`)
			answer("OK", "This is the server's name.")
		case "ENABLE":
			untagged("ENABLED")
			answer("OK", "The server has no extension to enable.")
		case "LOGOUT":
			deselect()
			untagged("BYE The server closes the connection.")
			answer("OK", "The session has ended.")
			ending = true
		case "LOGIN":
			if credentials, hasExpectedParts := texts(2); hasExpectedParts && !authenticated {
				login(credentials[0], credentials[1])
			} else {
				answer("BAD", "LOGIN takes a name and a password, once.")
			}
		case "AUTHENTICATE":
			response, hasExpectedParts := texts(2)
			if len(arguments) == 1 {
				response, hasExpectedParts = append(response, ""), arguments[0].list == nil
			}
			if !hasExpectedParts || authenticated {
				answer("BAD", "AUTHENTICATE takes a mechanism and a response, once.")
				break
			}
			if !strings.EqualFold(response[0], "PLAIN") {
				answer("NO", "This server takes the PLAIN mechanism alone.")
				break
			}
			if len(arguments) == 1 {
				fmt.Fprint(writer, "+ \r\n")
				if !flush() {
					return
				}
				if response[1], complete = readLine(imapService.timeout); !complete {
					return
				}
			}
			// RFC 4959 writes an empty initial response as "=", and RFC 4616 separates the
			// authorization identity, the user, and the password with NUL.
			if response[1] == "=" {
				response[1] = ""
			}
			decoded, err := base64.StdEncoding.DecodeString(response[1])
			if credentials := strings.Split(string(decoded), "\x00"); err != nil || len(credentials) != 3 || credentials[0] != "" && credentials[0] != credentials[1] {
				answer("BAD", "The response must be the PLAIN mechanism's message in base64.")
			} else {
				login(credentials[1], credentials[2])
			}
		case "NAMESPACE":
			untagged(`NAMESPACE (("" ".")) NIL NIL`)
			answer("OK", "Every mailbox is the account's own.")
		case "LIST", "LSUB":
			// A client of RFC 5258 may put selection options before the names and return options after them.
			onlySpecialUse := false
			if len(arguments) > 0 && arguments[0].list != nil {
				onlySpecialUse = slices.ContainsFunc(arguments[0].list, func(option argument) bool { return strings.EqualFold(option.text, "SPECIAL-USE") })
				arguments = arguments[1:]
			}
			if len(arguments) == 4 && strings.EqualFold(arguments[2].text, "RETURN") && arguments[3].list != nil {
				arguments = arguments[:2]
			}
			names, hasExpectedParts := texts(2)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			if names[1] == "" {
				untagged(`%s (\Noselect) "." ""`, verb)
				answer("OK", "The dot separates the levels of a mailbox name.")
				break
			}
			// The star of a pattern stands for any characters and the percent sign for any but the dot.
			matcher, err := regexp.Compile("(?s)^" + strings.NewReplacer(`\*`, ".*", "%", "[^.]*").Replace(regexp.QuoteMeta(withUpperCaseInbox(names[0]+names[1]))) + "$")
			if err != nil {
				outsideGrammar()
				break
			}
			imapService.store.mailboxesMutex.Lock()
			held := slices.Sorted(maps.Keys(imapService.store.mailboxes))
			imapService.store.mailboxesMutex.Unlock()
			for _, name := range held {
				attributes := `\HasNoChildren`
				if holdsBelow(held, name) {
					attributes = `\HasChildren`
				}
				use, special := specialUse[name]
				if special {
					attributes += " " + use
				}
				if matcher.MatchString(name) && (special || !onlySpecialUse) {
					untagged(`%s (%s) "." %s`, verb, attributes, imapString(name))
				}
			}
			answer("OK", "These are the mailboxes that the pattern matches.")
		case "CREATE":
			names, hasExpectedParts := texts(1)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			name, valid := storedName(strings.TrimSuffix(names[0], "."))
			if _, found := imapService.store.existing(name); found || !valid {
				answer("NO", "The server takes a new name that a mailbox may carry.")
				break
			}
			if err := imapService.store.createWithAncestors(name); err != nil {
				log.Print(err)
				answer("NO", "The server failed to create the mailbox.")
				break
			}
			answer("OK", "The mailbox exists now.")
		case "DELETE":
			names, hasExpectedParts := texts(1)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			name, _ := storedName(names[0])
			imapService.store.mailboxesMutex.Lock()
			deleted, found := imapService.store.mailboxes[name]
			var err error
			var refusal error
			switch {
			case !found:
				refusal = errors.New("[NONEXISTENT] The server holds no mailbox of that name.")
			case name == "INBOX":
				refusal = errors.New("[CANNOT] The INBOX stays.")
			case holdsBelow(slices.Collect(maps.Keys(imapService.store.mailboxes)), name):
				refusal = errors.New("[HASCHILDREN] The mailboxes below this one go first.")
			default:
				// A session that has selected the mailbox sees each of its messages go.
				delete(imapService.store.mailboxes, name)
				deleted.stateMutex.Lock()
				err = os.RemoveAll(deleted.directory)
				deleted.state.Messages = nil
				deleted.notify()
				deleted.stateMutex.Unlock()
			}
			imapService.store.mailboxesMutex.Unlock()
			switch {
			case refusal != nil:
				answer("NO", refusal.Error())
			case err != nil:
				log.Print(err)
				answer("NO", "The server failed to remove the mailbox's files.")
			default:
				answer("OK", "The mailbox is gone.")
			}
		case "RENAME":
			names, hasExpectedParts := texts(2)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			source, _ := storedName(names[0])
			target, valid := storedName(strings.TrimSuffix(names[1], "."))
			imapService.store.mailboxesMutex.Lock()
			var err error
			var refusal error
			if _, taken := imapService.store.mailboxes[target]; taken || !valid || strings.HasPrefix(target, source+".") {
				refusal = errors.New("The new name must be one that a mailbox may carry and that none carries, outside of the old name's levels.")
			} else if _, found := imapService.store.mailboxes[source]; !found || source == "INBOX" {
				refusal = errors.New("The server renames an existing mailbox other than the INBOX.")
			} else {
				for _, name := range slices.Collect(maps.Keys(imapService.store.mailboxes)) {
					if renamed := imapService.store.mailboxes[name]; err == nil && (name == source || strings.HasPrefix(name, source+".")) {
						renamed.stateMutex.Lock()
						newName := target + name[len(source):]
						directory := filepath.Join(imapService.store.directory, newName)
						if err = os.Rename(renamed.directory, directory); err == nil {
							renamed.directory = directory
							delete(imapService.store.mailboxes, name)
							imapService.store.mailboxes[newName] = renamed
						}
						renamed.stateMutex.Unlock()
					}
				}
				if err == nil {
					err = syncDirectory(imapService.store.directory)
				}
			}
			imapService.store.mailboxesMutex.Unlock()
			if err == nil && refusal == nil {
				err = imapService.store.createWithAncestors(target)
			}
			switch {
			case refusal != nil:
				answer("NO", refusal.Error())
			case err != nil:
				log.Print(err)
				answer("NO", "The server failed to rename the mailbox's directory.")
			default:
				answer("OK", "The mailbox carries its new name.")
			}
		case "STATUS":
			if len(arguments) != 2 || arguments[0].list != nil || arguments[1].list == nil {
				outsideGrammar()
				break
			}
			name, _ := storedName(arguments[0].text)
			opened, found := imapService.store.existing(name)
			if !found {
				answer("NO", "[NONEXISTENT] The server holds no mailbox of that name.")
				break
			}
			opened.stateMutex.Lock()
			var unseen, deleted, size int64
			for _, stored := range opened.state.Messages {
				size += stored.Size
				if !hasFlag(stored.Flags, `\Seen`) {
					unseen++
				}
				if hasFlag(stored.Flags, `\Deleted`) {
					deleted++
				}
			}
			counts := map[string]int64{"MESSAGES": int64(len(opened.state.Messages)), "RECENT": 0, "UIDNEXT": int64(opened.state.NextUID), "UIDVALIDITY": int64(opened.state.UIDValidity), "UNSEEN": unseen, "DELETED": deleted, "SIZE": size}
			opened.stateMutex.Unlock()
			var items []string
			for _, item := range arguments[1].list {
				count, known := counts[strings.ToUpper(item.text)]
				if !known {
					items = nil
					break
				}
				items = append(items, strings.ToUpper(item.text)+" "+strconv.FormatInt(count, 10))
			}
			if items == nil {
				outsideGrammar()
				break
			}
			untagged("STATUS %s (%s)", imapString(name), strings.Join(items, " "))
			answer("OK", "These are the mailbox's counts.")
		case "SELECT", "EXAMINE":
			deselect()
			names, hasExpectedParts := texts(1)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			name, _ := storedName(names[0])
			opened, found := imapService.store.existing(name)
			if !found {
				answer("NO", "[NONEXISTENT] The server holds no mailbox of that name.")
				break
			}
			opened.stateMutex.Lock()
			opened.watchers[watcher] = true
			flags := slices.Clone(systemFlags)
			firstUnseen, anyUnseen := 0, false
			for index, stored := range opened.state.Messages {
				view = append(view, viewedMessage{stored.UID, stored.changes})
				for _, flag := range stored.Flags {
					if !hasFlag(flags, flag) {
						flags = append(flags, flag)
					}
				}
				if !anyUnseen && !hasFlag(stored.Flags, `\Seen`) {
					firstUnseen, anyUnseen = index+1, true
				}
			}
			nextUID = opened.state.NextUID
			opened.stateMutex.Unlock()
			announced = nil
			announce(flags)
			untagged("%d EXISTS", len(view))
			untagged("0 RECENT")
			if anyUnseen {
				untagged("OK [UNSEEN %d] This is the first message without the \\Seen flag.", firstUnseen)
			}
			untagged(`OK [PERMANENTFLAGS (%s \*)] The mailbox keeps these flags and each keyword.`, strings.Join(flags, " "))
			untagged("OK [UIDNEXT %d] The next message takes this UID.", nextUID)
			untagged("OK [UIDVALIDITY %d] The UIDs hold under this number.", opened.state.UIDValidity)
			selected, readOnly = opened, verb == "EXAMINE"
			if readOnly {
				answer("OK", "[READ-ONLY] The mailbox is selected for reading.")
			} else {
				answer("OK", "[READ-WRITE] The mailbox is selected.")
			}
		case "CLOSE", "UNSELECT":
			var err error
			if verb == "CLOSE" && !readOnly {
				err = remove(func(stored storedMessage) bool { return hasFlag(stored.Flags, `\Deleted`) })
			}
			deselect()
			if err != nil {
				log.Print(err)
				answer("NO", "The server failed to remove the deleted messages.")
				break
			}
			answer("OK", "No mailbox is selected now.")
		case "EXPUNGE", "UID EXPUNGE":
			set, isSet := []numberRange{{first: 1, lastIsLargest: true}}, len(arguments) == 0
			if byUID && len(arguments) == 1 {
				set, isSet = parseSet(arguments[0].text)
			}
			if !isSet {
				outsideGrammar()
				break
			}
			if readOnly {
				answer("NO", "The mailbox is selected for reading.")
				break
			}
			if err := remove(func(stored storedMessage) bool {
				return hasFlag(stored.Flags, `\Deleted`) && inSet(set, stored.UID, math.MaxUint32)
			}); err != nil {
				log.Print(err)
				answer("NO", "The server failed to remove the deleted messages.")
				break
			}
			answer("OK", "The deleted messages are gone.")
		case "APPEND":
			last := len(arguments) - 1
			if last < 1 || last > 3 || arguments[0].list != nil || !arguments[last].isString {
				outsideGrammar()
				break
			}
			// A list of flags may stand before the message, and a date after the list or in its place.
			flags, valid := []string{}, true
			internalDate := time.Now()
			for index, optional := range arguments[1:last] {
				var err error
				if optional.list != nil && index == 0 {
					flags, valid = storableFlags(optional.list)
				} else if optional.isString && index == last-2 {
					internalDate, err = time.Parse("_2-Jan-2006 15:04:05 -0700", optional.text)
				} else {
					valid = false
				}
				valid = valid && err == nil
			}
			if !valid || arguments[last].text == "" {
				outsideGrammar()
				break
			}
			name, _ := storedName(arguments[0].text)
			target, found := imapService.store.existing(name)
			if !found {
				answer("NO", "[TRYCREATE] The server holds no mailbox of that name.")
				break
			}
			uid, err := target.deliver(strings.NewReader(arguments[last].text), flags, internalDate)
			if err != nil {
				log.Print(err)
				answer("NO", "The server failed to store the message.")
				break
			}
			answer("OK", fmt.Sprintf("[APPENDUID %d %d] The disk holds the message.", target.state.UIDValidity, uid))
		case "STORE", "UID STORE":
			if len(arguments) < 3 {
				outsideGrammar()
				break
			}
			set, isSet := parseSet(arguments[0].text)
			named, inView := positions(set, byUID)
			operation, silent := strings.CutSuffix(strings.ToUpper(arguments[1].text), ".SILENT")
			flagArguments := arguments[2:]
			if len(flagArguments) == 1 && flagArguments[0].list != nil {
				flagArguments = flagArguments[0].list
			}
			flags, valid := storableFlags(flagArguments)
			if !isSet || !inView || !valid || !slices.Contains([]string{"FLAGS", "+FLAGS", "-FLAGS"}, operation) {
				outsideGrammar()
				break
			}
			if readOnly {
				answer("NO", "The mailbox is selected for reading.")
				break
			}
			flagChanges := map[uint32][2][]string{}
			var err error
			someChanged, overLimit := false, false
			underSelectedLock(func() {
				for _, position := range named {
					index, found := selected.find(view[position].uid)
					if !found {
						continue
					}
					stored := &selected.state.Messages[index]
					updated := flags
					if operation == "+FLAGS" {
						updated = slices.Clone(stored.Flags)
						for _, flag := range flags {
							if !hasFlag(updated, flag) {
								updated = append(updated, flag)
							}
						}
					} else if operation == "-FLAGS" {
						updated = slices.DeleteFunc(slices.Clone(stored.Flags), func(flag string) bool { return hasFlag(flags, flag) })
					}
					if len(updated) > flagLimit {
						overLimit = true
						continue
					}
					flagChanges[stored.UID] = [2][]string{stored.Flags, updated}
					if !slices.Equal(updated, stored.Flags) {
						selected.changes++
						// A silent change stays unreported where the client knew the flags before it.
						if silent && view[position].changes == stored.changes {
							view[position].changes = selected.changes
						}
						stored.Flags, stored.changes, someChanged = updated, selected.changes, true
					}
					if !silent {
						view[position].changes = stored.changes
						reportFlags(position, *stored)
					}
				}
				if someChanged {
					err = selected.saveState()
				}
			})
			trainByFlags(flagChanges)
			switch {
			case err != nil:
				log.Print(err)
				answer("NO", "The server failed to store the flags.")
			case overLimit:
				answer("NO", fmt.Sprintf("[LIMIT] A message carries at most %d flags.", flagLimit))
			default:
				answer("OK", "The messages carry their new flags.")
			}
		case "COPY", "UID COPY", "MOVE", "UID MOVE":
			names, hasExpectedParts := texts(2)
			if !hasExpectedParts {
				outsideGrammar()
				break
			}
			set, isSet := parseSet(names[0])
			named, inView := positions(set, byUID)
			if !isSet || !inView {
				outsideGrammar()
				break
			}
			name, _ := storedName(names[1])
			target, found := imapService.store.existing(name)
			if !found {
				answer("NO", "[TRYCREATE] The server holds no mailbox of that name.")
				break
			}
			moving := strings.HasSuffix(verb, "MOVE")
			if moving && readOnly {
				answer("NO", "The mailbox is selected for reading.")
				break
			}
			var paths []string
			var copies []storedMessage
			selected.stateMutex.Lock()
			for _, position := range named {
				if index, found := selected.find(view[position].uid); found {
					stored := selected.state.Messages[index]
					paths, copies = append(paths, selected.messagePath(stored.UID)), append(copies, stored)
				}
			}
			selected.stateMutex.Unlock()
			// A copy is a second name of the message's file, which no writer changes.
			var temporaryFileNames []string
			var added []storedMessage
			var sourceUIDs, targetUIDs []uint32
			target.stateMutex.Lock()
			for index, source := range paths {
				temporary := filepath.Join(target.directory, temporaryPrefix+rand.Text())
				if os.Link(source, temporary) == nil {
					temporaryFileNames, added = append(temporaryFileNames, temporary), append(added, storedMessage{Flags: copies[index].Flags, InternalDate: copies[index].InternalDate, Size: copies[index].Size})
					sourceUIDs, targetUIDs = append(sourceUIDs, copies[index].UID), append(targetUIDs, target.state.NextUID+uint32(len(targetUIDs)))
				}
			}
			var err error
			if len(added) > 0 {
				err = target.add(temporaryFileNames, added)
			}
			target.stateMutex.Unlock()
			// A removal finds nothing where a rename has given the file its UID.
			for _, temporary := range temporaryFileNames {
				os.Remove(temporary)
			}
			copied := "The mailbox holds the copies."
			if len(added) > 0 {
				copied = fmt.Sprintf("[COPYUID %d %s %s] %s", target.state.UIDValidity, formatSet(sourceUIDs), formatSet(targetUIDs), copied)
			}
			if err == nil && moving {
				if len(added) > 0 {
					untagged("OK %s", copied)
				}
				copied = "The moved messages are gone from this mailbox."
				err = remove(func(stored storedMessage) bool { return slices.Contains(sourceUIDs, stored.UID) })
			}
			if err != nil {
				log.Print(err)
				answer("NO", "The server failed to store the copies.")
				break
			}
			trainedAs := map[string]string{}
			for _, uid := range targetUIDs {
				if isNamed(target, "Junk") {
					trainedAs[target.messagePath(uid)] = "spam"
				} else if isNamed(selected, "Junk") && !isNamed(target, "Trash") {
					trainedAs[target.messagePath(uid)] = "ham"
				}
			}
			imapService.filter.train(trainedAs)
			answer("OK", copied)
		case "FETCH", "UID FETCH":
			if len(arguments) != 2 {
				outsideGrammar()
				break
			}
			set, isSet := parseSet(arguments[0].text)
			named, inView := positions(set, byUID)
			itemArguments := arguments[1].list
			if itemArguments == nil {
				// A name outside of a list is one item or stands for several (RFC 3501 section 6.4.5).
				itemArguments = []argument{arguments[1]}
				const fast = "FLAGS INTERNALDATE RFC822.SIZE"
				const all = fast + " ENVELOPE"
				if expansion, isMacro := map[string]string{"FAST": fast, "ALL": all, "FULL": all + " BODY"}[strings.ToUpper(arguments[1].text)]; isMacro {
					itemArguments = nil
					for _, name := range strings.Fields(expansion) {
						itemArguments = append(itemArguments, argument{text: name})
					}
				}
			}
			items := []fetchItem{}
			if byUID {
				items = append(items, fetchItem{name: "UID"})
			}
			for _, itemArgument := range itemArguments {
				item := fetchItem{name: strings.ToUpper(itemArgument.text)}
				// The groups of an item that names a section are ".PEEK", the section specifier, and the
				// first byte and the byte count of a partial fetch.
				groups := regexp.MustCompile(`(?is)^BODY(\.PEEK)?\[(.*)\](?:<([0-9]+)\.([0-9]+)>)?$`).FindStringSubmatch(itemArgument.text)
				switch item.name {
				case "UID":
					if byUID {
						continue
					}
				case "FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY", "BODYSTRUCTURE":
				case "RFC822":
					item = fetchItem{name: "BODY[", label: "RFC822"}
				case "RFC822.HEADER":
					item = fetchItem{name: "BODY[", label: "RFC822.HEADER", section: "HEADER", peek: true}
				case "RFC822.TEXT":
					item = fetchItem{name: "BODY[", label: "RFC822.TEXT", section: "TEXT"}
				default:
					if groups == nil {
						isSet = false
						continue
					}
					_, valid := entity{}.section(groups[2])
					isSet = isSet && valid
					item = fetchItem{name: "BODY[", label: "BODY[" + groups[2] + "]", section: groups[2], peek: groups[1] != "", partial: groups[3] != ""}
					if item.partial {
						var firstErr, countErr error
						item.first, firstErr = strconv.ParseInt(groups[3], 10, 64)
						item.count, countErr = strconv.ParseInt(groups[4], 10, 64)
						item.label += "<" + groups[3] + ">"
						isSet = isSet && firstErr == nil && countErr == nil && item.count > 0
					}
				}
				items = append(items, item)
			}
			if !isSet || !inView || len(items) == 0 {
				outsideGrammar()
				break
			}
			// A message that another session has removed is skipped, so fetched and paths hold an
			// entry for each other message, and present holds its place in the view.
			var fetched []storedMessage
			var paths []string
			var present []int
			selected.stateMutex.Lock()
			for _, position := range named {
				if index, found := selected.find(view[position].uid); found {
					fetched, paths, present = append(fetched, selected.state.Messages[index]), append(paths, selected.messagePath(view[position].uid)), append(present, position)
				}
			}
			selected.stateMutex.Unlock()
			var read []uint32
			for index, stored := range fetched {
				needsContent := slices.ContainsFunc(items, func(item fetchItem) bool {
					return slices.Contains([]string{"ENVELOPE", "BODY", "BODYSTRUCTURE", "BODY["}, item.name)
				})
				var root entity
				if needsContent {
					// A message whose file another session has removed is skipped.
					content, err := os.ReadFile(paths[index])
					if err != nil {
						continue
					}
					root = parseEntity(content, "text/plain")
				}
				var data []string
				for _, item := range items {
					switch item.name {
					case "UID":
						data = append(data, fmt.Sprintf("UID %d", stored.UID))
					case "FLAGS":
						announce(stored.Flags)
						data = append(data, "FLAGS ("+strings.Join(stored.Flags, " ")+")")
					case "INTERNALDATE":
						data = append(data, stored.InternalDate.Format(`INTERNALDATE "02-Jan-2006 15:04:05 -0700"`))
					case "RFC822.SIZE":
						data = append(data, fmt.Sprintf("RFC822.SIZE %d", stored.Size))
					case "ENVELOPE":
						data = append(data, "ENVELOPE "+imapEnvelope(root.fields))
					case "BODY", "BODYSTRUCTURE":
						data = append(data, item.name+" "+bodyStructure(root, item.name == "BODYSTRUCTURE"))
					default:
						section, _ := root.section(item.section)
						if item.partial {
							section = section[min(item.first, int64(len(section))):]
							section = section[:min(item.count, int64(len(section)))]
						}
						data = append(data, fmt.Sprintf("%s {%d}\r\n%s", item.label, len(section), section))
						if !item.peek && !readOnly && !hasFlag(stored.Flags, `\Seen`) && !slices.Contains(read, stored.UID) {
							read = append(read, stored.UID)
						}
					}
				}
				untagged("%d FETCH (%s)", present[index]+1, strings.Join(data, " "))
				if needsContent && !flush() {
					return
				}
			}
			// A fetch of a section outside of BODY.PEEK sets the \Seen flag, which the report before the answer tells the client.
			var err error
			if len(read) > 0 {
				flagChanges := map[uint32][2][]string{}
				selected.stateMutex.Lock()
				for _, uid := range read {
					if index, found := selected.find(uid); found {
						stored := &selected.state.Messages[index]
						selected.changes++
						flagChanges[uid] = [2][]string{stored.Flags, append(slices.Clone(stored.Flags), `\Seen`)}
						stored.Flags, stored.changes = flagChanges[uid][1], selected.changes
					}
				}
				err = selected.saveState()
				selected.stateMutex.Unlock()
				trainByFlags(flagChanges)
			}
			if err != nil {
				log.Print(err)
				answer("NO", "The server failed to store the \\Seen flag.")
				break
			}
			answer("OK", "These are the messages' data.")
		case "SEARCH", "UID SEARCH":
			if len(arguments) > 1 && strings.EqualFold(arguments[0].text, "CHARSET") {
				if charset := strings.ToUpper(arguments[1].text); charset != "US-ASCII" && charset != "UTF-8" {
					answer("NO", "[BADCHARSET (US-ASCII UTF-8)] The server searches text in US-ASCII and in UTF-8.")
					break
				}
				arguments = arguments[2:]
			}
			key, _, valid := parseSearchKey([]argument{{list: arguments}}, 0)
			if !valid {
				outsideGrammar()
				break
			}
			// A message that another session has removed keeps its place, so each sequence number holds, and matches nothing.
			var searched []storedMessage
			var inMailbox []bool
			var paths []string
			selected.stateMutex.Lock()
			for _, viewed := range view {
				index, found := selected.find(viewed.uid)
				stored := storedMessage{UID: viewed.uid}
				if found {
					stored = selected.state.Messages[index]
				}
				searched, inMailbox, paths = append(searched, stored), append(inMailbox, found), append(paths, selected.messagePath(viewed.uid))
			}
			selected.stateMutex.Unlock()
			matching := ""
			for index, stored := range searched {
				var root entity
				found, parsed := false, false
				matches := key.matches(uint32(index+1), uint32(len(searched)), searched[len(searched)-1].UID, stored, func() (entity, bool) {
					if !parsed {
						content, err := os.ReadFile(paths[index])
						root, found, parsed = parseEntity(content, "text/plain"), err == nil, true
					}
					return root, found
				})
				if number := index + 1; matches && inMailbox[index] {
					if byUID {
						number = int(stored.UID)
					}
					matching += " " + strconv.Itoa(number)
				}
			}
			untagged("SEARCH%s", matching)
			answer("OK", "These are the messages that the keys select.")
		case "IDLE":
			if len(arguments) > 0 {
				outsideGrammar()
				break
			}
			fmt.Fprint(writer, "+ The server reports each change until DONE.\r\n")
			// The client's DONE ends the wait, so the session reads the next line while it waits.
			done := make(chan bool, 1)
			socket.SetReadDeadline(time.Now().Add(imapService.idleTimeout))
			go func() {
				line, err := reader.ReadSlice('\n')
				done <- err == nil && strings.EqualFold(string(line), "DONE\r\n")
			}()
			for idling := true; idling; {
				if !flush() {
					return
				}
				select {
				case <-watcher:
					if selected != nil {
						report(true)
					}
				case isDone := <-done:
					if !isDone {
						untagged("BYE IDLE ends with the line DONE within the server's timeout.")
						return
					}
					idling = false
				}
			}
			answer("OK", "The server has stopped reporting.")
		default:
			answer("BAD", "This server takes the commands of IMAP4rev1 and of its capabilities.")
		}
	}
}
