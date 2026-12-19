package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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

// commandsBeforeLogin lists the commands that a client may send before its login.
var commandsBeforeLogin = []string{"CAPABILITY", "NOOP", "LOGOUT", "ID", "LOGIN", "AUTHENTICATE"}

// imapCapabilities lists what the server tells a client that it speaks.
const imapCapabilities = "IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ ID ENABLE"

// literalMarker matches the end of a line that announces a literal. The first group is the
// literal's size, and the second holds the plus sign of a literal that skips the continuation
// request (RFC 7888).
var literalMarker = regexp.MustCompile(`\{([0-9]+)(\+?)\}$`)

// An imapServer serves IMAP4rev1 (RFC 3501) for the account's mailboxes on a listener that speaks
// TLS from the first byte. timeout bounds the wait for a command before the login, for the rest of
// a command, and for a write. idleTimeout bounds the wait for a command after the login.
type imapServer struct {
	account        *account
	timeout        time.Duration
	idleTimeout    time.Duration
	messageTimeout time.Duration
	loginPause     time.Duration
	connections    chan struct{}
}

func (s *imapServer) serve(listener net.Listener) error {
	for {
		socket, err := listener.Accept()
		if err != nil {
			return err
		}
		go s.serveConnection(socket.(*tls.Conn))
	}
}

// serveConnection speaks IMAP with one client until either side ends the connection. The capacity
// of connections is the number of clients that the server speaks with at a time.
func (s *imapServer) serveConnection(socket *tls.Conn) {
	defer socket.Close()
	reader, writer := bufio.NewReaderSize(socket, commandBytes), bufio.NewWriter(socket)
	flush := func() bool {
		socket.SetWriteDeadline(time.Now().Add(s.timeout))
		return writer.Flush() == nil
	}
	defer flush()
	untagged := func(format string, values ...any) {
		fmt.Fprintf(writer, "* "+format+"\r\n", values...)
	}
	socket.SetDeadline(time.Now().Add(s.timeout))
	if socket.Handshake() != nil {
		return
	}
	select {
	case s.connections <- struct{}{}:
		defer func() { <-s.connections }()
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

	authenticated, ending := false, false
	failedLogins, commands := 0, 0
	untagged("OK [CAPABILITY %s] imaild is ready.", imapCapabilities)
commands:
	for !ending && flush() {
		wait := s.timeout
		if authenticated {
			wait = s.idleTimeout
		}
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
			if marker[2] == "" {
				fmt.Fprint(writer, "+ Send the literal.\r\n")
				if !flush() {
					return
				}
			}
			literal := make([]byte, size)
			socket.SetReadDeadline(time.Now().Add(s.messageTimeout))
			if _, err := io.ReadFull(reader, literal); err != nil {
				return
			}
			if line, complete = readLine(s.timeout); !complete {
				return
			}
			if budget -= size + int64(len(line)); budget < 0 {
				untagged("BYE The command is larger than this server takes.")
				return
			}
			lines, literals = append(lines, line), append(literals, string(literal))
		}
		socket.SetWriteDeadline(time.Now().Add(s.timeout))
		tag, verb, arguments, wellFormed := parseCommand(lines, literals)
		if tag == "" {
			untagged("BAD A command begins with a tag and a name.")
			continue
		}
		answer := func(status, text string) {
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
		// login answers a login with the name and the password. Each failure waits for loginPause
		// before its answer.
		login := func(user, password string) {
			if s.account.authenticates(user, password) {
				authenticated = true
				answer("OK", "[CAPABILITY "+imapCapabilities+"] The login succeeded.")
				return
			}
			time.Sleep(s.loginPause)
			answer("NO", "[AUTHENTICATIONFAILED] The login failed.")
			if failedLogins++; failedLogins == loginAttempts {
				untagged("BYE The connection has failed as many logins as this server takes.")
				ending = true
			}
		}
		switch {
		case !wellFormed:
			answer("BAD", "The command's arguments are outside of its grammar.")
			continue
		case !authenticated && !slices.Contains(commandsBeforeLogin, verb):
			answer("BAD", "Before the login this server takes "+strings.Join(commandsBeforeLogin, ", ")+".")
			continue
		}
		switch verb {
		case "CAPABILITY":
			untagged("CAPABILITY %s", imapCapabilities)
			answer("OK", "These are the server's capabilities.")
		case "NOOP":
			answer("OK", "The server did nothing.")
		case "ID":
			untagged(`ID ("name" "imaild")`)
			answer("OK", "This is the server's name.")
		case "ENABLE":
			untagged("ENABLED")
			answer("OK", "The server has no extension to enable.")
		case "LOGOUT":
			untagged("BYE The server closes the connection.")
			answer("OK", "The session has ended.")
			ending = true
		case "LOGIN":
			if credentials, shaped := texts(2); shaped && !authenticated {
				login(credentials[0], credentials[1])
			} else {
				answer("BAD", "LOGIN takes a name and a password, once.")
			}
		case "AUTHENTICATE":
			response, shaped := texts(2)
			if len(arguments) == 1 {
				response, shaped = append(response, ""), arguments[0].list == nil
			}
			if !shaped || authenticated {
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
				if response[1], complete = readLine(s.timeout); !complete {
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
		default:
			answer("BAD", "This server takes the commands of IMAP4rev1 and of its capabilities.")
		}
	}
}
