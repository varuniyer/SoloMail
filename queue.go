package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// A message that the relay has yet to take waits firstRetry after its first failed attempt and then
// as long as it has been queued, up to four hours.
const firstRetry = 5 * time.Minute

// An envelope is the content of a queued message's envelope file: the MAIL FROM address, the RCPT
// addresses that the message waits to reach, and the time of the submission.
type envelope struct {
	Sender     string
	Recipients []string
	Queued     time.Time
}

// A relay is the SMTP server that takes every queued message: its host and port, and the login
// that it asks for. Its certificate must chain to one of the roots, or to a system root when roots is nil.
type relay struct {
	address  string
	user     string
	password string
	roots    *x509.CertPool
}

// A queue holds each submitted message in its directory as a message file and an envelope file of
// one name, until the relay has taken it for every recipient. The hostname is the name that it
// gives the relay for itself. A message without a nextAttempt is due.
type queue struct {
	directory   string
	relay       relay
	hostname    string
	now         func() time.Time
	added       chan struct{}
	nextAttempt map[string]time.Time
}

// openQueue creates the directory where it is missing and removes what an earlier process left
// outside the queued messages: each temporary file, and each message file that lacks an envelope file.
func openQueue(directory string, relay relay, hostname string) (*queue, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name, isMessage := strings.CutSuffix(entry.Name(), ".message")
		_, err := os.Stat(filepath.Join(directory, name+".envelope"))
		if isMessage && errors.Is(err, os.ErrNotExist) || strings.HasPrefix(entry.Name(), temporaryPrefix) {
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return nil, err
			}
		}
	}
	return &queue{directory: directory, relay: relay, hostname: hostname, now: time.Now, added: make(chan struct{}, 1), nextAttempt: map[string]time.Time{}}, nil
}

// offer hands the message to the relay for the envelope's recipients over TLS that verifies the
// relay's certificate for its host name, and returns the error that each recipient met, which is
// nil for a recipient whose copy the relay took.
func (q *queue) offer(queued envelope, messagePath string) map[string]error {
	outcomes := map[string]error{}
	record := func(recipients []string, err error) map[string]error {
		for _, recipient := range recipients {
			outcomes[recipient] = err
		}
		return outcomes
	}
	connection, err := smtp.DialTLS(q.relay.address, &tls.Config{RootCAs: q.relay.roots})
	if err != nil {
		return record(queued.Recipients, err)
	}
	defer connection.Close()
	if err := connection.Hello(q.hostname); err != nil {
		return record(queued.Recipients, err)
	}
	if err := connection.Auth(sasl.NewPlainClient("", q.relay.user, q.relay.password)); err != nil {
		return record(queued.Recipients, err)
	}
	if err := connection.Mail(queued.Sender, nil); err != nil {
		return record(queued.Recipients, err)
	}
	var taken []string
	for _, recipient := range queued.Recipients {
		if err := connection.Rcpt(recipient, nil); err != nil {
			outcomes[recipient] = err
		} else {
			taken = append(taken, recipient)
		}
	}
	if len(taken) == 0 {
		return outcomes
	}
	message, err := os.Open(messagePath)
	if err != nil {
		return record(taken, err)
	}
	defer message.Close()
	data, err := connection.Data()
	if err != nil {
		return record(taken, err)
	}
	// A copy that stops early leaves the data open, so the relay discards the part that it holds.
	if _, err := io.Copy(data, message); err != nil {
		return record(taken, err)
	}
	return record(taken, data.Close())
}

// sendDue offers the relay each queued message whose attempt is due, and returns the time until
// the earliest later attempt when a message still waits. It saves the envelope without the
// recipients that the relay took, and it removes the files of a message that waits for none.
func (q *queue) sendDue() (time.Duration, bool) {
	entries, err := os.ReadDir(q.directory)
	if err != nil {
		log.Print(err)
		return firstRetry, true
	}
	for _, entry := range entries {
		name, isEnvelope := strings.CutSuffix(entry.Name(), ".envelope")
		if due, scheduled := q.nextAttempt[name]; !isEnvelope || scheduled && due.After(q.now()) {
			continue
		}
		path := filepath.Join(q.directory, name)
		var queued envelope
		encoded, err := os.ReadFile(path + ".envelope")
		if err == nil {
			err = json.Unmarshal(encoded, &queued)
		}
		if err == nil && len(queued.Recipients) > 0 {
			outcomes := q.offer(queued, path+".message")
			var waiting []string
			for _, recipient := range queued.Recipients {
				if err := outcomes[recipient]; err != nil {
					log.Printf("The relay has yet to take the queued message %s: %v", name, err)
					waiting = append(waiting, recipient)
				}
			}
			if len(waiting) < len(queued.Recipients) {
				queued.Recipients = waiting
				err = saveJSON(path+".envelope", queued)
			}
			q.nextAttempt[name] = q.now().Add(min(max(q.now().Sub(queued.Queued), firstRetry), 4*time.Hour))
		}
		if err == nil && len(queued.Recipients) == 0 {
			err = os.Remove(path + ".envelope")
			if err == nil {
				err = syncDirectory(q.directory)
			}
			if err == nil {
				err = os.Remove(path + ".message")
				delete(q.nextAttempt, name)
			}
		}
		if err != nil {
			log.Print(err)
			q.nextAttempt[name] = q.now().Add(firstRetry)
		}
	}
	earliest, waits := time.Time{}, false
	for _, due := range q.nextAttempt {
		if !waits || due.Before(earliest) {
			earliest, waits = due, true
		}
	}
	return earliest.Sub(q.now()), waits
}
