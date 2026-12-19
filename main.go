// The imaild command receives one person's mail over SMTP and stores each message as a file in the
// INBOX directory under a data directory.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/emersion/go-smtp"
)

// A backend gives each connection a session that delivers to the mailbox. The recipients are
// the addresses and domains that it accepts mail for, in lower case.
type backend struct {
	mailbox    *mailbox
	recipients map[string]bool
}

func (b *backend) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &session{backend: b}, nil
}

type session struct {
	*backend
}

func (s *session) Mail(string, *smtp.MailOptions) error {
	return nil
}

// go-smtp passes "postmaster" without a domain, which the recipients then name only as a whole.
func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	address := strings.ToLower(to)
	if !s.recipients[address] && !s.recipients[address[strings.LastIndex(address, "@")+1:]] {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "This server holds mail only for the addresses and domains it accepts."}
	}
	return nil
}

// Data answers after the mailbox holds the message, and passes on go-smtp's own refusal of a message.
func (s *session) Data(message io.Reader) error {
	_, err := s.mailbox.deliver(message)
	var refusal *smtp.SMTPError
	if err == nil || errors.As(err, &refusal) {
		return err
	}
	log.Print(err)
	return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The server failed to store the message."}
}

func (s *session) Reset() {}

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
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	log.Fatal(server.ListenAndServe())
}
