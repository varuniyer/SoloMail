package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"PBKDF2-passwords/pseudoterminal"
)

const meUser = "me"

type dialog struct {
	connection net.Conn
	reader     *bufio.Reader
	roots      *x509.CertPool
}

func openDialog(network, address string, roots *x509.CertPool, encrypted bool) (*dialog, error) {
	connection, err := net.Dial(network, address)
	if err != nil {
		return nil, err
	}
	socket := &dialog{connection, bufio.NewReader(connection), roots}
	if encrypted {
		socket.startTLS()
	}
	connection.SetDeadline(time.Now().Add(time.Minute))
	return socket, nil
}

func (socket *dialog) startTLS() {
	socket.connection = tls.Client(socket.connection, &tls.Config{RootCAs: socket.roots, ServerName: "localhost"})
	socket.reader = bufio.NewReader(socket.connection)
}

// A reply ends at its first line with a space after the code, and an empty line reads a reply without sending.
func (socket *dialog) smtp(line string, code int) error {
	if line != "" {
		if _, err := io.WriteString(socket.connection, line+"\r\n"); err != nil {
			return err
		}
	}
	for {
		answer, err := socket.reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("after %.60q: %w", line, err)
		}
		if len(answer) > 3 && answer[3] == ' ' {
			if !strings.HasPrefix(answer, fmt.Sprint(code)) {
				return fmt.Errorf("%.60q got %q, expected %d", line, answer, code)
			}
			return nil
		}
	}
}

// The tag is "t", so a line that starts with it answers the command.
func (socket *dialog) imap(command, status string) error {
	if _, err := io.WriteString(socket.connection, "t "+command+"\r\n"); err != nil {
		return err
	}
	for {
		answer, err := socket.reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("after %.80q: %w", command, err)
		}
		if strings.HasPrefix(answer, "t ") {
			if !strings.HasPrefix(answer, "t "+status+" ") {
				return fmt.Errorf("%.80q got %q, expected %s", command, answer, status)
			}
			return nil
		}
	}
}

func deliver(address string, roots *x509.CertPool, recipient, content string, code int) error {
	socket, err := openDialog("tcp", address, roots, false)
	if err != nil {
		return err
	}
	defer socket.connection.Close()
	for _, step := range []struct {
		line string
		code int
	}{{"", 220}, {"EHLO client.invalid", 250}, {"STARTTLS", 220}} {
		if err := socket.smtp(step.line, step.code); err != nil {
			return err
		}
	}
	socket.startTLS()
	for _, step := range []struct {
		line string
		code int
	}{{"EHLO client.invalid", 250}, {"MAIL FROM:<sender@client.invalid>", 250}, {"RCPT TO:<" + recipient + ">", 250}, {"DATA", 354}, {content + ".", code}, {"QUIT", 221}} {
		if err := socket.smtp(step.line, step.code); err != nil {
			return err
		}
	}
	return nil
}

func rawMessage(from, subject, body string) string {
	return "From: <" + from + ">\r\nTo: <me@example.org>\r\nSubject: " + subject + "\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nMessage-ID: <" + subject + "@client.invalid>\r\n\r\n" + body + "\r\n"
}

func plainCredential(password string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + meUser + "\x00" + password))
}

func submit(network, address string, roots *x509.CertPool, encrypted bool, recipients ...string) error {
	socket, err := openDialog(network, address, roots, encrypted)
	if err != nil {
		return err
	}
	defer socket.connection.Close()
	type step struct {
		line string
		code int
	}
	steps := []step{{"", 220}, {"EHLO a", 250}, {"MAIL FROM:<me@example.org>", 530}, {"AUTH LOGIN", 504}, {"AUTH PLAIN " + plainCredential("wrong"), 535}, {"AUTH PLAIN", 334}, {plainCredential(mePassword), 235},
		{"MAIL FROM:<other@elsewhere.invalid>", 550}, {"MAIL FROM:<me@example.org>", 250}}
	for _, recipient := range recipients {
		steps = append(steps, step{"RCPT TO:<" + recipient + ">", 250})
	}
	steps = append(steps, step{"DATA", 354}, step{rawMessage("me@example.org", "sent", "body") + ".", 250},
		step{"MAIL FROM:<me@example.org>", 250}, step{"RCPT TO:<a@b.invalid>", 250}, step{"DATA", 354}, step{rawMessage("other@elsewhere.invalid", "forged", "body") + ".", 550}, step{"QUIT", 221})
	for _, next := range steps {
		if err := socket.smtp(next.line, next.code); err != nil {
			return err
		}
	}
	return nil
}

func runIMAPCommands(network, address string, roots *x509.CertPool, encrypted bool, arrive func() error) error {
	socket, err := openDialog(network, address, roots, encrypted)
	if err != nil {
		return err
	}
	defer socket.connection.Close()
	if _, err := socket.reader.ReadString('\n'); err != nil {
		return err
	}
	appended := rawMessage("me@example.org", "appended", "text of the appended message")
	ok := func(commands ...string) error {
		for _, command := range commands {
			if err := socket.imap(command, "OK"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := errors.Join(ok("CAPABILITY", "NOOP", `ID NIL`), socket.imap("SELECT INBOX", "BAD"), socket.imap("LOGIN "+meUser+" wrong", "NO"),
		ok("AUTHENTICATE PLAIN "+plainCredential(mePassword), "ENABLE UTF8=ACCEPT", "NAMESPACE", `LIST "" ""`, `LIST "" "*"`, `LIST (SUBSCRIBED) "" "%" RETURN (SPECIAL-USE STATUS (MESSAGES))`,
			"CREATE Kept.Inner", "STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY UNSEEN DELETED SIZE)",
			fmt.Sprintf("APPEND INBOX (\\Seen) {%d+}\r\n%s", len(appended), appended), "SELECT INBOX")); err != nil {
		return err
	}
	for _, key := range []string{"ALL", "ANSWERED", "UNSEEN", "NOT DELETED", "OR FROM sender SUBJECT first", "TO me", "CC x", "BCC x", "BEFORE 1-Jan-2030", "SINCE 1-Jan-2020", "ON 2-Mar-2026",
		"SENTBEFORE 1-Jan-2030", "SENTSINCE 1-Jan-2020", "SENTON 2-Mar-2026", "LARGER 10", "SMALLER 100000", "BODY pills", "TEXT hello", `HEADER Message-ID ""`, "KEYWORD $Junk", "UNKEYWORD $Junk", "UID 1:*", "1:2"} {
		if err := ok("UID SEARCH " + key); err != nil {
			return err
		}
	}
	if err := socket.imap("UID SEARCH RETURN (COUNT) ALL", "BAD"); err != nil {
		return err
	}
	if err := ok("FETCH 1:* (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY BODYSTRUCTURE)", "UID FETCH 1:* (BODY.PEEK[] BODY.PEEK[HEADER] BODY.PEEK[TEXT]<0.10>)",
		"FETCH 1 BODY[HEADER.FIELDS (SUBJECT)]", `STORE 1 +FLAGS (\Answered $Junk)`, `STORE 1 -FLAGS ($Junk)`, `STORE 1 +FLAGS ($NotJunk)`, `UID STORE 1:* FLAGS.SILENT (\Seen)`,
		"COPY 1:* Kept", "COPY 1 Junk", "UID MOVE 2 Junk", "SELECT Junk", "COPY 1 INBOX", "MOVE 1 Trash", "EXAMINE INBOX", "SELECT INBOX"); err != nil {
		return err
	}
	if _, err := io.WriteString(socket.connection, "t IDLE\r\n"); err != nil {
		return err
	}
	if _, err := socket.reader.ReadString('\n'); err != nil {
		return err
	}
	if err := arrive(); err != nil {
		return err
	}
	// The delivery's announcement shows that the idle session saw it.
	for {
		line, err := socket.reader.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.Contains(line, "EXISTS") {
			break
		}
	}
	if _, err := io.WriteString(socket.connection, "DONE\r\n"); err != nil {
		return err
	}
	for {
		line, err := socket.reader.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "t OK ") {
			break
		}
	}
	return errors.Join(ok(`STORE 1 +FLAGS (\Deleted)`, "EXPUNGE", `UID STORE 1:* +FLAGS (\Deleted)`, "UID EXPUNGE 1:2", "CLOSE",
		"RENAME Kept Renamed", "STATUS Renamed (MESSAGES)", "DELETE Renamed.Inner", "DELETE Renamed"),
		socket.imap("DELETE INBOX", "NO"), socket.imap("RENAME INBOX Former", "NO"), socket.imap("SELECT Absent", "NO"), socket.imap("BOGUS", "BAD"), ok("LOGOUT"))
}

func everyRequest(solomail, work string) (failure error) {
	running, err := newServers(solomail, work)
	if err != nil {
		return err
	}
	hash, err := pseudoterminal.Hash(solomail, mePassword)
	if err != nil {
		return err
	}
	if err := errors.Join(os.WriteFile(work+"/me-password-hash", hash, 0o600), os.WriteFile(work+"/me-password", []byte(mePassword), 0o600)); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	reportListener, err := net.Listen("unix", work+"/reports")
	if err != nil {
		return err
	}
	go http.Serve(reportListener, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		switch {
		case strings.Contains(string(content), "not-a-report"):
			responseWriter.WriteHeader(http.StatusBadRequest)
		case strings.Contains(string(content), "report-fails"):
			responseWriter.WriteHeader(http.StatusInternalServerError)
		}
	}))
	certificate, err := tls.LoadX509KeyPair(work+"/certificate.pem", work+"/key.pem")
	if err != nil {
		return err
	}
	// The servers under test present the certificate that the relay does.
	roots.AddCert(certificate.Leaf)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		return err
	}
	taken := new(atomic.Int32)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				reader, inData := bufio.NewReader(connection), false
				io.WriteString(connection, "220 relay\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					answer := "250 ok"
					switch {
					case inData && line != ".\r\n":
						continue
					case inData:
						inData = false
						taken.Add(1)
					case strings.HasPrefix(line, "EHLO"):
						answer = "250-relay\r\n250 AUTH PLAIN"
					case strings.HasPrefix(line, "AUTH"):
						answer = "235 ok"
					case strings.Contains(line, "refused@"):
						answer = "550 5.1.1 refused"
					case strings.Contains(line, "later@"):
						answer = "451 4.0.0 later"
					case strings.HasPrefix(line, "DATA"):
						inData, answer = true, "354 send"
					}
					io.WriteString(connection, answer+"\r\n")
				}
			}()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return err
	}
	relay := "localhost:" + port
	data := work + "/data"
	served := []string{"-data-directory", data, "-hostname", "mail.example.org", "-recipients", "me@example.org, example.net, reports@example.org", "-user", meUser,
		"-password-hash", work + "/me-password-hash", "-relay", relay, "-relay-user", "relay", "-relay-password", work + "/me-password", "-dkim-domain", "example.org",
		"-dkim-selector", "selector", "-dkim-key", work + "/dkim-key.pem", "-certificate", work + "/certificate.pem", "-certificate-key", work + "/key.pem"}
	with := func(more ...string) []string { return append(append([]string{}, served...), more...) }
	for _, arguments := range [][]string{
		{"-help"}, {"-hostname", "x"},
		with("-large-message-count", "0"), with("-smtp-connections", "0"), with("-certificate-key", ""), with("-mta-sts-domains", "example.org"), with("-delivery-socket", "x"),
		with("-pgp-public-key", work+"/absent"), with("-pgp-public-key", work+"/key.pem", "-mta-sts-listen", "127.0.0.1:0"),
		with("-listen", "fd/x"), with("-listen", "fd/99"), with("-tls-ended-by-proxy", "-imap-listen", "192.0.2.1:1"), with("-listen", "no.such.host.invalid:25"),
		with("-password-hash", work+"/absent"), with("-password-hash", work+"/key.pem"), with("-dkim-key", work+"/absent"), with("-dkim-key", work+"/me-password"),
		with("-dkim-key", work+"/certificate.pem"), with("-certificate", work+"/absent"), with("-relay-password", work+"/absent"),
		with("-data-directory", work+"/me-password"), with("-report-addresses", "x@elsewhere.invalid", "-delivery-socket", "x"), with("-mta-sts-mode", "bogus", "-mta-sts-listen", "127.0.0.1:0"),
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		output, err := exec.CommandContext(ctx, solomail, arguments...).CombinedOutput()
		var exit *exec.ExitError
		if ctx.Err() != nil {
			cancel()
			return fmt.Errorf("solomail %v served: %s", arguments, output)
		}
		cancel()
		if err != nil && !errors.As(err, &exit) {
			return err
		}
	}
	common := append(served, "-timeout", "5s", "-message-bytes", "6000000", "-delivery-socket", work+"/reports", "-report-addresses", "reports@example.org",
		"-blocklists", "blocklist.invalid")

	// Each server ends by printing its goroutines, so its output shows for a failed test alone.
	var printed bytes.Buffer
	defer func() {
		if failure != nil {
			os.Stderr.Write(printed.Bytes())
		}
	}()
	// The first server inherits its sockets, as the parent process passes them, and serves its user plain text, since a proxy ends TLS.
	start := func(files []*os.File, arguments ...string) (*exec.Cmd, error) {
		server := exec.Command(solomail, arguments...)
		server.Env = append(os.Environ(), "SSL_CERT_FILE="+work+"/certificate.pem")
		server.ExtraFiles, server.Stdout, server.Stderr = files, &printed, &printed
		return server, server.Start()
	}
	inherit := func(network, address string) (*os.File, string, error) {
		listener, err := net.Listen(network, address)
		if err != nil {
			return nil, "", err
		}
		defer listener.Close()
		if unix, isUnix := listener.(*net.UnixListener); isUnix {
			unix.SetUnlinkOnClose(false)
		}
		file, err := listener.(interface{ File() (*os.File, error) }).File()
		return file, listener.Addr().String(), err
	}
	quit := func(server *exec.Cmd) {
		server.Process.Signal(syscall.SIGQUIT)
		server.Wait()
	}

	smtpFile, smtpAddress, err := inherit("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	submissionFile, submissionSocket, err := inherit("unix", work+"/submission")
	if err != nil {
		return err
	}
	imapFile, imapSocket, err := inherit("unix", work+"/imap")
	if err != nil {
		return err
	}
	const policyPort, loopback = "8486", "127.0.0.1:"
	inherited := []*os.File{smtpFile, submissionFile, imapFile}
	server, err := start(inherited, append(common, "-listen", "fd/3", "-submission-listen", "fd/4", "-imap-listen", "fd/5",
		"-tls-ended-by-proxy", "-mta-sts-listen", loopback+policyPort, "-mta-sts-mode", "testing")...)
	if err != nil {
		return err
	}
	for _, file := range inherited {
		file.Close()
	}
	err = func() error {
		for _, session := range [][]struct {
			line string
			code int
		}{
			{{"", 220}, {"HELO", 501}, {"HELO a", 250}, {"NOOP", 250}, {"VRFY me", 252}, {"RSET", 250}, {"BOGUS", 500}, {"DATA", 503}, {"RCPT TO:<me@example.org>", 503}, {"MAIL FROM:<a@client.invalid>", 530}, {"STARTTLS x", 503}, {"AUTH PLAIN AA==", 502}, {"QUIT", 221}},
			{{"", 220}, {strings.Repeat("x", 20000), 500}},
			{{"", 220}, {"NOOP\x00", 500}},
		} {
			socket, err := openDialog("tcp", smtpAddress, roots, false)
			if err != nil {
				return err
			}
			for _, step := range session {
				if err := socket.smtp(step.line, step.code); err != nil {
					return err
				}
			}
			socket.connection.Close()
		}
		// A connection that stays silent meets the server's timeout.
		silent, err := openDialog("tcp", smtpAddress, roots, false)
		if err != nil {
			return err
		}
		defer silent.connection.Close()
		if err := errors.Join(silent.smtp("", 220), silent.smtp("", 421)); err != nil {
			return err
		}
		large := rawMessage("sender@client.invalid", "large", strings.Repeat(strings.Repeat("y", 70)+"\r\n", 60000))
		for _, sent := range []struct {
			recipient, message string
			code               int
		}{
			{"me@example.org", rawMessage("sender@client.invalid", "first", "hello"), 250},
			{"anyone@example.net", rawMessage("sender@client.invalid", "domain", "cheap pills offer"), 250},
			{"reports@example.org", rawMessage("sender@client.invalid", "report", "a report"), 250},
			{"reports@example.org", rawMessage("sender@client.invalid", "not-a-report", "not one"), 550},
			{"reports@example.org", rawMessage("sender@client.invalid", "report-fails", "fails"), 451},
			{"me@example.org", large, 250},
			{"me@example.org", rawMessage("me@example.org", "forged", "x"), 550},
			{"me@example.org", "no header\r\n", 550},
		} {
			if err := deliver(smtpAddress, roots, sent.recipient, sent.message, sent.code); err != nil {
				return err
			}
		}
		// Several large messages at once take the server past the number that it holds.
		var sending sync.WaitGroup
		failures := make([]error, 6)
		for number := range failures {
			sending.Add(1)
			go func() {
				defer sending.Done()
				failures[number] = deliver(smtpAddress, roots, "me@example.org", large, 250)
			}()
		}
		sending.Wait()
		if err := errors.Join(failures...); err != nil {
			return err
		}
		if err := submit("unix", submissionSocket, roots, false, "friend@b.invalid", "refused@b.invalid", "later@b.invalid"); err != nil {
			return err
		}
		if err := runIMAPCommands("unix", imapSocket, roots, false, func() error {
			return deliver(smtpAddress, roots, "me@example.org", rawMessage("sender@client.invalid", "idle", "x"), 250)
		}); err != nil {
			return err
		}
		if err := running.await(policyPort); err != nil {
			return err
		}
		for _, path := range []string{"/.well-known/mta-sts.txt", "/absent"} {
			response, err := http.Get("http://" + loopback + policyPort + path)
			if err != nil {
				return err
			}
			response.Body.Close()
		}
		for deadline := time.Now().Add(time.Minute); taken.Load() == 0; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				return errors.New("The relay took zero messages.")
			}
		}
		return nil
	}()
	quit(server)
	if err != nil {
		return err
	}

	// A second start meets what the first left, with an unreadable spam filter state and a queued temporary file.
	for name, content := range map[string]string{".spam-filter.json": "{", "queue/orphan.message": "x", "queue/.tmp-orphan": "x", "queue/broken.envelope": "{"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	const secondSMTPPort, secondSubmissionPort, secondIMAPPort = "2529", "4659", "9939"
	server, err = start(nil, append(common, "-listen", loopback+secondSMTPPort, "-submission-listen", loopback+secondSubmissionPort, "-imap-listen", loopback+secondIMAPPort)...)
	if err != nil {
		return err
	}
	defer quit(server)
	if err := running.await(secondSMTPPort, secondSubmissionPort, secondIMAPPort); err != nil {
		return err
	}
	if err := submit("tcp", loopback+secondSubmissionPort, roots, true, "friend@b.invalid"); err != nil {
		return err
	}
	if err := runIMAPCommands("tcp", loopback+secondIMAPPort, roots, true, func() error {
		return deliver(loopback+secondSMTPPort, roots, "me@example.org", rawMessage("sender@client.invalid", "again", "x"), 250)
	}); err != nil {
		return err
	}
	// A data directory whose write permission is removed fails each change.
	if err := os.Chmod(data, 0o500); err != nil {
		return err
	}
	defer os.Chmod(data, 0o700)
	socket, err := openDialog("tcp", loopback+secondIMAPPort, roots, true)
	if err != nil {
		return err
	}
	defer socket.connection.Close()
	socket.reader.ReadString('\n')
	return errors.Join(socket.imap("LOGIN "+meUser+" "+mePassword, "OK"), socket.imap("CREATE Locked", "NO"))
}
