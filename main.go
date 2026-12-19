// The imaild command receives one person's mail over SMTP with STARTTLS and stores each message as
// a file in the INBOX directory under a data directory.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-smtp"
)

// A backend gives each connection a session that delivers to the mailbox. The recipients are
// the addresses and domains that it accepts mail for, in lower case. The resolver answers the DNS
// lookups of the checks.
type backend struct {
	mailbox    *mailbox
	recipients map[string]bool
	resolver   spf.DNSResolver
}

func (b *backend) NewSession(connection *smtp.Conn) (smtp.Session, error) {
	return &session{backend: b, connection: connection}, nil
}

// A session's deliveredTo holds one Delivered-To header line for each recipient that it has
// accepted for the message in progress, with the address as the client wrote it. Its sender is
// that message's MAIL FROM address.
type session struct {
	*backend
	connection  *smtp.Conn
	sender      string
	deliveredTo string
}

// Mail admits a message only on a connection that STARTTLS has encrypted, with RFC 3207's reply.
func (s *session) Mail(sender string, _ *smtp.MailOptions) error {
	if _, encrypted := s.connection.TLSConnectionState(); !encrypted {
		return &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Must issue a STARTTLS command first"}
	}
	s.sender = sender
	return nil
}

// go-smtp passes "postmaster" without a domain, which the recipients then name only as a whole.
func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	address := strings.ToLower(to)
	if !s.recipients[address] && !s.recipients[address[strings.LastIndex(address, "@")+1:]] {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "This server holds mail only for the addresses and domains it accepts."}
	}
	s.deliveredTo += "Delivered-To: " + to + "\r\n"
	return nil
}

// hostCharacters keeps the characters of a host name or an address literal and puts a question
// mark for every other one, because a client chooses each name that the stored headers quote.
func hostCharacters(name string) string {
	return strings.Map(func(character rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]", character) {
			return character
		}
		return '?'
	}, name)
}

// Data answers after the mailbox holds the message under its Delivered-To headers, a Received
// header, and an Authentication-Results header. That header reports the SPF check of the MAIL FROM
// domain, or of the HELO name under an empty MAIL FROM, and the check of each DKIM signature,
// or a DKIM permerror for a header that go-msgauth fails to read.
func (s *session) Data(message io.Reader) error {
	content, err := io.ReadAll(message)
	if err != nil {
		return err
	}
	// One deadline covers every lookup, so a slow name server holds a session for 20 seconds at most.
	lookups, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	helo := hostCharacters(s.connection.Hostname())
	spfResult, _ := spf.CheckHostWithSender(s.connection.Conn().RemoteAddr().(*net.TCPAddr).IP, s.connection.Hostname(), s.sender, spf.WithResolver(s.resolver), spf.WithContext(lookups))
	spfReport := &authres.SPFResult{Value: authres.ResultValue(spfResult)}
	if at := strings.LastIndex(s.sender, "@"); at >= 0 {
		spfReport.From = hostCharacters(s.sender[at+1:])
	} else {
		spfReport.Helo = helo
	}
	results := []authres.Result{spfReport}
	// go-msgauth verifies the first ten signatures, which bounds the work that one message asks for.
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(content), &dkim.VerifyOptions{
		LookupTXT:        func(name string) ([]string, error) { return s.resolver.LookupTXT(lookups, name) },
		MaxVerifications: 10,
	})
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		results = append(results, &authres.DKIMResult{Value: authres.ResultPermError})
	} else if len(verifications) == 0 {
		results = append(results, &authres.DKIMResult{Value: authres.ResultNone})
	}
	for _, verification := range verifications {
		report := &authres.DKIMResult{Value: authres.ResultFail, Domain: hostCharacters(verification.Domain)}
		switch {
		case verification.Err == nil:
			report.Value = authres.ResultPass
		case dkim.IsTempFail(verification.Err):
			report.Value = authres.ResultTempError
		case dkim.IsPermFail(verification.Err):
			report.Value = authres.ResultPermError
		}
		results = append(results, report)
	}
	state, _ := s.connection.TLSConnectionState()
	_, err = s.mailbox.deliver(strings.NewReader(s.deliveredTo + fmt.Sprintf("Received: from %s (%s) by %s with ESMTPS (%s %s); %s\r\nAuthentication-Results: %s\r\n%s",
		helo, s.connection.Conn().RemoteAddr(), s.connection.Server().Domain, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z),
		authres.Format(s.connection.Server().Domain, results), content)))
	if err != nil {
		log.Print(err)
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The server failed to store the message."}
	}
	return nil
}

func (s *session) Reset() {
	s.sender = ""
	s.deliveredTo = ""
}

func (s *session) Logout() error {
	return nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:2525", "address to serve SMTP on")
	data := flag.String("data", "", "directory that holds the mailboxes")
	hostname := flag.String("hostname", "", "name that the server gives for itself")
	recipients := flag.String("recipients", "", "addresses and domains to accept mail for, separated by commas")
	certificateFile := flag.String("certificate", "", "file that holds the TLS certificate chain in PEM")
	keyFile := flag.String("key", "", "file that holds the certificate's private key in PEM")
	messageBytes := flag.Int64("message-bytes", 50_000_000, "number of bytes that a message must stay below")
	recipientLimit := flag.Int("recipient-limit", 100, "number of recipients to accept for one message")
	timeout := flag.Duration("timeout", 5*time.Minute, "time to wait for a client to send a command or take a reply")
	flag.Parse()
	if *data == "" || *hostname == "" || *recipients == "" || *certificateFile == "" || *keyFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	opened, err := openMailbox(filepath.Join(*data, "INBOX"))
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(*certificateFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	receiving := &backend{mailbox: opened, recipients: map[string]bool{}, resolver: net.DefaultResolver}
	for _, recipient := range strings.Split(*recipients, ",") {
		receiving.recipients[strings.ToLower(strings.TrimSpace(recipient))] = true
	}
	server := smtp.NewServer(receiving)
	server.Addr = *listen
	server.Domain = *hostname
	server.MaxMessageBytes = *messageBytes
	server.MaxRecipients = *recipientLimit
	server.ReadTimeout = *timeout
	server.WriteTimeout = *timeout
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	log.Fatal(server.ListenAndServe())
}
