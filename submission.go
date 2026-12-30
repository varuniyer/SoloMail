package main

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	pbkdf2passwords "PBKDF2-passwords"
)

// An account is the name of solomail's one user and the check of that user's password hash.
type account struct {
	user  string
	check *pbkdf2passwords.Check
}

// accountOf returns the account of the user whose password has the hash, which must be a line
// of the form "$pbkdf2-sha256$i=<iterations>$<salt>$<key>".
func accountOf(user, passwordHash string) (account, error) {
	check, err := pbkdf2passwords.DollarFirst.Read(passwordHash, nil)
	if err != nil {
		return account{}, errors.New("The password hash must be a line that \"solomail hash\" printed.")
	}
	return account{user: user, check: check}, nil
}

// authenticates tells whether the name and the password are the account's. It derives the
// password's key for every name, so a wrong name takes as long to refuse as a wrong password.
func (loginAccount account) authenticates(user, password string) bool {
	accepted := loginAccount.check.Accepts(password)
	return subtle.ConstantTimeCompare([]byte(user), []byte(loginAccount.user)) == 1 && accepted
}

// A submission gives each connection of the submission listener a session that signs and queues
// the account's messages. The recipients are the addresses and domains that solomail accepts mail for.
type submission struct {
	recipients map[string]bool
	signer     dkimSigner
	queue      *queue
}

func (submissionServer *submission) newSession(connection *serverConnection) session {
	return &submissionSession{submission: submissionServer, connection: connection}
}

// A submissionSession's envelope is that of the message in progress.
type submissionSession struct {
	*submission
	connection *serverConnection
	envelope   envelope
}

func (clientSession *submissionSession) mail(sender string) *reply {
	if !clientSession.connection.authenticated {
		return &reply{530, "5.7.0 This server takes a message only after AUTH."}
	}
	if !accepted(clientSession.recipients, sender) {
		return &reply{550, "5.7.1 The MAIL FROM address must be one that this server accepts mail for."}
	}
	clientSession.envelope = envelope{Sender: sender}
	return nil
}

func (clientSession *submissionSession) rcpt(recipient string) *reply {
	clientSession.envelope.Recipients = append(clientSession.envelope.Recipients, recipient)
	return nil
}

// data answers after the disk holds the message under a Received header and a DKIM signature in a
// file of the queue and then the envelope in a file of the same name. The envelope's file makes
// the two a queued message, so it takes its name last. A value in added then asks for an attempt.
func (clientSession *submissionSession) data(content []byte) *reply {
	// A bare CR or LF would reach the relay, where a server that takes one for a line's end could
	// read the rest of this message as commands.
	if bytes.ContainsAny(bytes.ReplaceAll(content, []byte("\r\n"), nil), "\r\n") {
		return &reply{550, "5.6.0 Each line of the message must end with CRLF, and a CR or an LF must stand nowhere else."}
	}
	fields, afterHeader, _ := splitHeader(content)
	from, found := fromAddress(fields)
	if !found {
		return fromRefusal
	}
	if !accepted(clientSession.recipients, from) {
		return &reply{550, "5.7.1 The From header's address must be one that this server accepts mail for."}
	}
	state := clientSession.connection.tlsState
	signatureField, err := clientSession.signer.signatureField(fields, afterHeader, time.Now())
	// A proxy that ended the TLS leaves the connection without a version and a cipher suite to name.
	encryption := ""
	if state.Version != 0 {
		encryption = fmt.Sprintf(" (%s %s)", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
	}
	var messageFile *os.File
	if err == nil {
		messageFile, err = os.CreateTemp(clientSession.queue.directory, "*.message")
	}
	if err == nil {
		err = writeAndSync(messageFile, io.MultiReader(strings.NewReader(fmt.Sprintf("Received: by %s with ESMTPSA%s; %s\r\n",
			clientSession.queue.hostname, encryption, time.Now().Format(time.RFC1123Z))+signatureField), bytes.NewReader(content)))
		if err == nil {
			clientSession.envelope.Queued = clientSession.queue.now()
			err = saveJSON(strings.TrimSuffix(messageFile.Name(), ".message")+".envelope", clientSession.envelope)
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
	case clientSession.queue.added <- struct{}{}:
	default:
	}
	return nil
}

func (clientSession *submissionSession) reset() {
	clientSession.envelope = envelope{}
}
