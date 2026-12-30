package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// lineBytes is the length of the longest command line with its CRLF, which RFC 5321 section
// 4.5.3.1.6 gives for a line of text.
const lineBytes = 1000

// commandsBetweenMessages is the number of commands, beside one RCPT for each recipient of the
// recipient limit, that a connection may send from its start or from its last accepted message on.
const commandsBetweenMessages = 50

// A server serves SMTP on one listener. STARTTLS starts the encryption, AUTH logs in the account
// of a listener that has one, and each connection gets a session once TLS covers it, or at once
// for a proxy that ended its TLS.
type server struct {
	hostname        string
	messageBytes    int64
	recipientLimit  int
	timeout         time.Duration
	messageTimeout  time.Duration
	encryption      *tls.Config
	account         *account
	tlsEndedByProxy bool
	largeMessages   *largeMessages
	newSession      func(*serverConnection) session
	// The capacity of connections is the number of clients that the server speaks with at a time,
	// and connections is nil for a listener without that bound.
	connections chan struct{}
}

// A serverConnection is what a session knows of its client: the peer's TCP address, which is nil over a
// Unix socket, the client's last HELO or EHLO name, the TLS session, and whether the account has logged in.
type serverConnection struct {
	peer          *net.TCPAddr
	helo          string
	tlsState      tls.ConnectionState
	authenticated bool
}

// A session takes the messages of one connection. Each method returns the reply that refuses its
// step, or nil where the server gives its own reply of success. The data is the message as the
// client sent it, and reset ends the message in progress.
type session interface {
	mail(sender string) *reply
	rcpt(recipient string) *reply
	data(content []byte) *reply
	reset()
}

var tooLarge = &reply{552, "5.3.4 The message is larger than this server takes."}

// mailboxSyntax matches an address whose characters around an "@" are printable ASCII characters
// other than the angle brackets.
var mailboxSyntax = regexp.MustCompile(`^[!-;=?-~]+@[!-;=?-~]+$`)

// path returns the address between the angle brackets that follow the keyword at the argument's
// start, and the parameters after them.
func path(argument, keyword string) (address string, parameters []string, wellFormed bool) {
	if len(argument) <= len(keyword) || !strings.EqualFold(argument[:len(keyword)], keyword) || argument[len(keyword)] != '<' {
		return "", nil, false
	}
	address, afterAddress, closed := strings.Cut(argument[len(keyword)+1:], ">")
	return address, strings.Fields(afterAddress), closed && (afterAddress == "" || afterAddress[0] == ' ')
}

func (smtpService *server) serve(listener net.Listener) error {
	for {
		socket, err := listener.Accept()
		if err != nil {
			return err
		}
		go smtpService.serveConnection(socket)
	}
}

// serveConnection speaks SMTP with one client until either side ends the connection. It reads one
// command after the other from the bytes that have arrived and writes the replies in the same
// order, at the latest when it has read every byte, which is what PIPELINING asks for (RFC 2920).
func (smtpService *server) serveConnection(socket net.Conn) {
	defer func() { socket.Close() }()
	// Only submission takes a Unix socket, and its sessions read no peer address.
	peer, _ := socket.RemoteAddr().(*net.TCPAddr)
	connection := &serverConnection{peer: peer}
	reader, writer := bufio.NewReaderSize(socket, lineBytes), bufio.NewWriter(timedConnection{socket, smtpService.timeout})
	var active session
	flush := func() bool { return writer.Flush() == nil }
	defer flush()
	large := largeCount{bound: smtpService.largeMessages}
	defer large.end()
	answer := func(code int, text string) {
		fmt.Fprintf(writer, "%d %s\r\n", code, text)
	}
	// handshake finishes the TLS handshake and makes a reader of the TLS stream, so each command after
	// the handshake comes from inside TLS (RFC 3207 section 6).
	handshake := func(encrypted *tls.Conn) bool {
		encrypted.SetDeadline(time.Now().Add(smtpService.timeout))
		if err := encrypted.Handshake(); err != nil {
			return false
		}
		socket, connection.tlsState, connection.helo = encrypted, encrypted.ConnectionState(), ""
		reader, writer = bufio.NewReaderSize(socket, lineBytes), bufio.NewWriter(timedConnection{socket, smtpService.timeout})
		active = smtpService.newSession(connection)
		return true
	}
	if encrypted, fromFirstByte := socket.(*tls.Conn); fromFirstByte && !handshake(encrypted) {
		return
	}
	if smtpService.connections != nil {
		select {
		case smtpService.connections <- struct{}{}:
			defer func() { <-smtpService.connections }()
		default:
			answer(421, "4.3.2 The server speaks with as many clients as it takes at a time.")
			return
		}
	}
	if smtpService.tlsEndedByProxy {
		active = smtpService.newSession(connection)
	}
	// readLine returns the client's next line without its CRLF, or false after its reply to a line
	// that the timeout or lineBytes cuts short or that holds a NUL or a CR or LF outside of its CRLF.
	readLine := func() (string, bool) {
		socket.SetReadDeadline(time.Now().Add(smtpService.timeout))
		line, err := reader.ReadSlice('\n')
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			answer(421, "4.4.2 The connection stayed idle for the server's timeout.")
		case errors.Is(err, bufio.ErrBufferFull):
			answer(500, "5.5.2 A command line must stay within "+strconv.Itoa(lineBytes)+" bytes.")
		case err != nil:
		case !bytes.HasSuffix(line, []byte("\r\n")) || bytes.ContainsAny(line[:len(line)-2], "\r\x00"):
			answer(500, "5.5.2 A command line must end with CRLF and hold no other CR and no NUL.")
		default:
			return string(line[:len(line)-2]), true
		}
		return "", false
	}
	mailed, recipients, commands := false, 0, 0
	reset := func() {
		mailed, recipients = false, 0
		if active != nil {
			active.reset()
		}
	}
	// answerOrRefuse answers with the refusal, or with the code and the text where the refusal is nil.
	answerOrRefuse := func(refusal *reply, code int, text string) bool {
		if refusal != nil {
			code, text = refusal.code, refusal.text
		}
		answer(code, text)
		return refusal == nil
	}
	answer(220, smtpService.hostname+" ESMTP")
	for reader.Buffered() > 0 || flush() {
		line, complete := readLine()
		if !complete {
			return
		}
		if commands++; commands > commandsBetweenMessages+smtpService.recipientLimit {
			answer(421, "4.7.0 The connection sent too many commands without an accepted message.")
			return
		}
		verb, argument, _ := strings.Cut(line, " ")
		switch verb = strings.ToUpper(verb); verb {
		case "HELO", "EHLO":
			if argument == "" {
				answer(501, "5.5.4 The command must name the connection.")
				break
			}
			connection.helo = argument
			reset()
			lines := []string{smtpService.hostname}
			if verb == "EHLO" {
				lines = append(lines, "PIPELINING", "SIZE "+strconv.FormatInt(smtpService.messageBytes, 10), "8BITMIME", "ENHANCEDSTATUSCODES")
				if active == nil {
					lines = append(lines, "STARTTLS")
				} else if smtpService.account != nil {
					lines = append(lines, "AUTH PLAIN")
				}
			}
			for _, extension := range lines[:len(lines)-1] {
				fmt.Fprintf(writer, "250-%s\r\n", extension)
			}
			answer(250, lines[len(lines)-1])
		case "STARTTLS":
			switch {
			case active != nil || argument != "":
				answer(503, "5.5.1 STARTTLS takes no argument and starts TLS once.")
			case reader.Buffered() > 0:
				answer(503, "5.5.1 STARTTLS must be the last command that a client sends in plain text.")
				return
			default:
				answer(220, "2.0.0 The server is ready to start TLS.")
				if !flush() || !handshake(tls.Server(socket, smtpService.encryption)) {
					return
				}
			}
		case "AUTH":
			mechanism, response, responded := strings.Cut(argument, " ")
			switch {
			case smtpService.account == nil || active == nil:
				answer(502, "5.5.1 The submission listener alone takes AUTH.")
			case connection.authenticated || mailed:
				answer(503, "5.5.1 AUTH comes once and before MAIL.")
			case !strings.EqualFold(mechanism, "PLAIN"):
				answer(504, "5.5.4 This server takes the PLAIN mechanism alone.")
			default:
				if !responded {
					answer(334, "")
					if !flush() {
						return
					}
					if response, complete = readLine(); !complete {
						return
					}
				}
				// RFC 4954 section 4 writes an empty response as "=", and RFC 4616 separates the
				// authorization identity, the user, and the password with NUL.
				if response == "=" {
					response = ""
				}
				decoded, err := base64.StdEncoding.DecodeString(response)
				login := strings.Split(string(decoded), "\x00")
				switch {
				case err != nil || len(login) != 3:
					answer(501, "5.5.2 The response must be the PLAIN mechanism's message in base64.")
				case login[0] != "" && login[0] != login[1] || !smtpService.account.authenticates(login[1], login[2]):
					answer(535, "5.7.8 The login failed.")
				default:
					connection.authenticated = true
					answer(235, "2.7.0 The login succeeded.")
				}
			}
		case "MAIL":
			sender, parameters, wellFormed := path(argument, "FROM:")
			var refusal *reply
			for _, parameter := range parameters {
				name, value, _ := strings.Cut(strings.ToUpper(parameter), "=")
				size, err := strconv.ParseInt(value, 10, 64)
				switch {
				case name == "SIZE" && err == nil && size <= smtpService.messageBytes, name == "BODY" && (value == "7BIT" || value == "8BITMIME"), name == "AUTH" && smtpService.account != nil:
				case name == "SIZE" && err == nil:
					refusal = tooLarge
				default:
					refusal = &reply{555, "5.5.4 This server takes the MAIL parameters SIZE and BODY, and AUTH where it offers AUTH."}
				}
			}
			switch {
			case active == nil:
				answer(530, "5.7.0 Must issue a STARTTLS command first")
			case connection.helo == "" || mailed:
				answer(503, "5.5.1 MAIL follows HELO or EHLO and begins one message at a time.")
			case !wellFormed || sender != "" && !mailboxSyntax.MatchString(sender):
				answer(501, "5.1.7 MAIL must read FROM:<address> with an address that this server can read.")
			case refusal != nil:
				answer(refusal.code, refusal.text)
			default:
				mailed = answerOrRefuse(active.mail(sender), 250, "2.1.0 The server takes the sender.")
			}
		case "RCPT":
			recipient, parameters, wellFormed := path(argument, "TO:")
			switch {
			case !mailed:
				answer(503, "5.5.1 RCPT follows an accepted MAIL.")
			case !wellFormed || len(parameters) > 0 || !mailboxSyntax.MatchString(recipient) && !strings.EqualFold(recipient, "postmaster"):
				answer(501, "5.1.3 RCPT must read TO:<address> with an address that this server can read and no parameter.")
			case recipients == smtpService.recipientLimit:
				answer(452, "4.5.3 The message has as many recipients as this server takes for one message.")
			case answerOrRefuse(active.rcpt(recipient), 250, "2.1.5 The server takes the recipient."):
				recipients++
			}
		case "DATA":
			if recipients == 0 || argument != "" {
				answer(503, "5.5.1 DATA takes no argument and follows an accepted RCPT.")
				break
			}
			answer(354, "Send the message, and end it with a line that holds one dot.")
			if !flush() {
				return
			}
			socket.SetReadDeadline(time.Now().Add(smtpService.messageTimeout))
			var content []byte
			size := int64(0)
			refused := false
			// begun holds the bytes of a line's start while they can still become the line ".\r\n", and
			// lastKept holds the last two bytes of the message so far, which are CRLF where a line starts
			// (RFC 5321 section 2.3.8).
			for begun, lastKept := "", "\r\n"; begun != ".\r\n"; {
				octet, err := reader.ReadByte()
				if errors.Is(err, os.ErrDeadlineExceeded) {
					answer(421, "4.4.2 The message took longer to arrive than the server's message timeout.")
				}
				if err != nil {
					return
				}
				if lastKept == "\r\n" && strings.HasPrefix(".\r\n", begun+string(octet)) {
					begun += string(octet)
					continue
				}
				// A dot that begins any other line is the one that the client put before the line's own
				// first dot (RFC 5321 section 4.5.2), so it stays out of the message.
				kept := strings.TrimPrefix(begun, ".") + string(octet)
				if size += int64(len(kept)); size > largeMessageBytes && !refused && !large.begin() {
					refused, content = true, nil
				}
				if size <= smtpService.messageBytes && !refused {
					content = append(content, kept...)
				}
				begun, lastKept = "", (lastKept + kept)[len(kept):]
			}
			switch _, _, whole := splitHeader(content); {
			case size > smtpService.messageBytes:
				answer(tooLarge.code, tooLarge.text)
			case refused:
				answer(452, "4.3.1 The server holds as many large messages as it takes at a time.")
			case !whole:
				answer(552, "5.3.4 The message's header is larger than this server takes.")
			case answerOrRefuse(active.data(content), 250, "2.0.0 The disk holds the message."):
				commands = 0
			}
			large.end()
			reset()
		case "RSET":
			reset()
			answer(250, "2.0.0 The server has dropped the message in progress.")
		case "NOOP":
			answer(250, "2.0.0 The server did nothing.")
		case "VRFY":
			answer(252, "2.1.5 The server verifies an address when it takes a message for it.")
		case "QUIT":
			answer(221, "2.0.0 The server closes the connection.")
			return
		default:
			answer(500, "5.5.2 This server knows the commands HELO, EHLO, STARTTLS, AUTH, MAIL, RCPT, DATA, RSET, NOOP, VRFY, and QUIT.")
		}
	}
}
