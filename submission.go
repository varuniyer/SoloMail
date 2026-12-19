package main

import (
	"bytes"
	"crypto"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// An account is the name of imaild's one user and the PBKDF2-HMAC-SHA-256 hash of that user's
// password: the key that the iterations derive from the password and the salt.
type account struct {
	user       string
	iterations int
	salt       []byte
	key        []byte
}

// hashPassword returns the password's hash under a new random salt, in the form
// "$pbkdf2-sha256$i=<iterations>$<salt>$<key>" with the salt and the key in base64 without padding.
func hashPassword(password string, iterations int) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s", iterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), err
}

// accountOf returns the account of the user whose password has the hash, which must have the
// form that hashPassword writes.
func accountOf(user, passwordHash string) (account, error) {
	parts := strings.Split(passwordHash, "$")
	if len(parts) == 5 && parts[0] == "" && parts[1] == "pbkdf2-sha256" && strings.HasPrefix(parts[2], "i=") {
		iterations, iterationsErr := strconv.Atoi(parts[2][2:])
		salt, saltErr := base64.RawStdEncoding.DecodeString(parts[3])
		key, keyErr := base64.RawStdEncoding.DecodeString(parts[4])
		if iterationsErr == nil && saltErr == nil && keyErr == nil && iterations > 0 && len(key) > 0 {
			return account{user: user, iterations: iterations, salt: salt, key: key}, nil
		}
	}
	return account{}, errors.New("The password hash must be a line that \"imaild hash\" printed.")
}

// authenticates tells whether the name and the password are the account's. It derives the
// password's key for every name, so a wrong name takes as long to refuse as a wrong password.
func (a account) authenticates(user, password string) bool {
	key, err := pbkdf2.Key(sha256.New, password, a.salt, a.iterations, len(a.key))
	return subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1 && err == nil && subtle.ConstantTimeCompare(key, a.key) == 1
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
// the account's messages. The recipients are the addresses and domains that imaild accepts mail for.
type submission struct {
	account    account
	recipients map[string]bool
	signing    *dkim.SignOptions
	queue      *queue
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
	s.envelope = envelope{Sender: sender}
	return nil
}

func (s *submissionSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.envelope.Recipients = append(s.envelope.Recipients, to)
	return nil
}

// Data answers after the disk holds the message under a Received header and a DKIM signature in a
// file of the queue and then the envelope in a file of the same name. The envelope's file makes
// the two a queued message, so it takes its name last. A value in added then asks for an attempt.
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
		messageFile, err = os.CreateTemp(s.queue.directory, "*.message")
	}
	if err == nil {
		err = writeAndSync(messageFile, io.MultiReader(strings.NewReader(fmt.Sprintf("Received: by %s with ESMTPSA (%s %s); %s\r\n",
			s.connection.Server().Domain, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z))+signatureWriter.Signature()), bytes.NewReader(content)))
		if err == nil {
			s.envelope.Queued = s.queue.now()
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
	select {
	case s.queue.added <- struct{}{}:
	default:
	}
	return nil
}

func (s *submissionSession) Reset() {
	s.envelope = envelope{}
}

func (s *submissionSession) Logout() error {
	return nil
}
