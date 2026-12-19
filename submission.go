package main

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"golang.org/x/crypto/bcrypt"
)

// An account is the name of imaild's one user and the bcrypt hash of that user's password.
type account struct {
	user         string
	passwordHash []byte
}

// authenticates tells whether the name and the password are the account's. It compares the
// password for every name, so a wrong name takes as long to refuse as a wrong password.
func (a account) authenticates(user, password string) bool {
	passwordMatches := bcrypt.CompareHashAndPassword(a.passwordHash, []byte(password)) == nil
	return subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1 && passwordMatches
}

// An envelope is the content of a queued message's envelope file: the MAIL FROM address and the
// RCPT addresses that the message waits to reach.
type envelope struct {
	Sender     string
	Recipients []string
}

// signing returns the options of the DKIM signature that a submitted message gets. The signature
// covers each named header field once, and a name whose field is absent or that stands twice makes
// a field that joins the message later break the signature (RFC 6376 section 5.4).
func signing(domain, selector string, key crypto.Signer) *dkim.SignOptions {
	return &dkim.SignOptions{
		Domain:                 domain,
		Selector:               selector,
		Signer:                 key,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys: []string{"From", "From", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID", "In-Reply-To", "References",
			"MIME-Version", "Content-Type", "Content-Transfer-Encoding"},
	}
}

// A submission gives each connection of the submission listener a session that signs and queues
// the account's messages. The recipients are the addresses and domains that imaild accepts mail
// for, and the queue is the directory that holds each queued message with its envelope.
type submission struct {
	account    account
	recipients map[string]bool
	signing    *dkim.SignOptions
	queue      string
}

func (s *submission) NewSession(connection *smtp.Conn) (smtp.Session, error) {
	return &submissionSession{submission: s, connection: connection}, nil
}

// A submissionSession's envelope is that of the message in progress.
type submissionSession struct {
	*submission
	connection    *smtp.Conn
	authenticated bool
	envelope      envelope
}

func (s *submissionSession) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

func (s *submissionSession) Auth(mechanism string) (sasl.Server, error) {
	if mechanism != sasl.Plain {
		return nil, smtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity, user, password string) error {
		if identity != "" && identity != user || !s.account.authenticates(user, password) {
			return smtp.ErrAuthFailed
		}
		s.authenticated = true
		return nil
	}), nil
}

func (s *submissionSession) Mail(sender string, _ *smtp.MailOptions) error {
	if !s.authenticated {
		return &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "This server takes a message only after AUTH."}
	}
	if !accepted(s.recipients, sender) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "The MAIL FROM address must be one that this server accepts mail for."}
	}
	s.envelope.Sender = sender
	return nil
}

func (s *submissionSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.envelope.Recipients = append(s.envelope.Recipients, to)
	return nil
}

// Data answers after the disk holds the message under a Received header and a DKIM signature in a
// file of the queue and then the envelope in a file of the same name. The envelope's file makes
// the two a queued message, so it takes its name last.
func (s *submissionSession) Data(message io.Reader) error {
	content, err := io.ReadAll(message)
	if err != nil {
		return err
	}
	fields, _ := splitHeader(content)
	from, found := fromAddress(fields)
	if !found {
		return fromRefusal
	}
	if !accepted(s.recipients, from) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "The From header's address must be one that this server accepts mail for."}
	}
	state, _ := s.connection.TLSConnectionState()
	signatureWriter, err := dkim.NewSigner(s.signing)
	if err == nil {
		if _, err = signatureWriter.Write(content); err == nil {
			err = signatureWriter.Close()
		}
	}
	var messageFile *os.File
	if err == nil {
		messageFile, err = os.CreateTemp(s.queue, "*.message")
	}
	if err == nil {
		err = writeAndSync(messageFile, io.MultiReader(strings.NewReader(fmt.Sprintf("Received: by %s with ESMTPSA (%s %s); %s\r\n",
			s.connection.Server().Domain, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z))+signatureWriter.Signature()), bytes.NewReader(content)))
		if err == nil {
			err = saveJSON(strings.TrimSuffix(messageFile.Name(), ".message")+".envelope", s.envelope)
		}
		if err != nil {
			os.Remove(messageFile.Name())
		}
	}
	if err != nil {
		log.Print(err)
		return storeFailure
	}
	return nil
}

func (s *submissionSession) Reset() {
	s.envelope = envelope{}
}

func (s *submissionSession) Logout() error {
	return nil
}
