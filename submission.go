package main

import (
	"bytes"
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
)

// An account is the name of solomail's one user and the PBKDF2-HMAC-SHA-256 hash of that user's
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
	return account{}, errors.New("The password hash must be a line that \"solomail hash\" printed.")
}

// authenticates tells whether the name and the password are the account's. It derives the
// password's key for every name, so a wrong name takes as long to refuse as a wrong password.
func (loginAccount account) authenticates(user, password string) bool {
	key, err := pbkdf2.Key(sha256.New, password, loginAccount.salt, loginAccount.iterations, len(loginAccount.key))
	return subtle.ConstantTimeCompare([]byte(user), []byte(loginAccount.user)) == 1 && err == nil && subtle.ConstantTimeCompare(key, loginAccount.key) == 1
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
