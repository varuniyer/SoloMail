// The imaild command receives one person's mail over SMTP with STARTTLS and stores each message as
// a file in the INBOX directory under a data directory.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
)

// A backend gives each connection a session that delivers to the mailbox. The recipients are
// the addresses and domains that it accepts mail for, in lower case.
type backend struct {
	mailbox    *mailbox
	recipients map[string]bool
}

func (b *backend) NewSession(connection *smtp.Conn) (smtp.Session, error) {
	return &session{backend: b, connection: connection}, nil
}

// A session's deliveredTo holds one Delivered-To header line for each recipient that it has
// accepted for the message in progress, with the address as the client wrote it.
type session struct {
	*backend
	connection  *smtp.Conn
	deliveredTo string
}

// Mail admits a message only on a connection that STARTTLS has encrypted, with RFC 3207's reply.
func (s *session) Mail(string, *smtp.MailOptions) error {
	if _, encrypted := s.connection.TLSConnectionState(); !encrypted {
		return &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Must issue a STARTTLS command first"}
	}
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

// Data answers after the mailbox holds the message under its Delivered-To headers and a Received
// header, and passes on go-smtp's own refusal of a message. The client chose its HELO name, so the header keeps only the characters
// of a host name or an address literal.
func (s *session) Data(message io.Reader) error {
	state, _ := s.connection.TLSConnectionState()
	_, err := s.mailbox.deliver(io.MultiReader(strings.NewReader(s.deliveredTo+fmt.Sprintf("Received: from %s (%s) by %s with ESMTPS (%s %s); %s\r\n",
		strings.Map(func(character rune) rune {
			if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]", character) {
				return character
			}
			return '?'
		}, s.connection.Hostname()),
		s.connection.Conn().RemoteAddr(), s.connection.Server().Domain, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z))), message))
	var refusal *smtp.SMTPError
	if err == nil || errors.As(err, &refusal) {
		return err
	}
	log.Print(err)
	return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The server failed to store the message."}
}

func (s *session) Reset() {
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
	receiving := &backend{mailbox: opened, recipients: map[string]bool{}}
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
