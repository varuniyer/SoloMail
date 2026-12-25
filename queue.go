package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	client "net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A message that the relay has yet to take waits firstRetry after its first failed attempt and then
// as long as it has been queued, up to four hours, and its last attempt comes at the age lifetime.
const (
	firstRetry = 5 * time.Minute
	lifetime   = 3 * 24 * time.Hour
)

// An envelope is the content of a queued message's envelope file. Recipients are the RCPT addresses
// that the message waits to reach, and Failed gives a sentence about the failure of each address
// that it has stopped waiting for.
type envelope struct {
	Sender     string
	Recipients []string
	Queued     time.Time
	Failed     []failedRecipient
}

type failedRecipient struct {
	Recipient string
	Sentence  string
}

// A relay is the SMTP server that takes every queued message: its host and port, and the login
// that it asks for. Its certificate must chain to one of the roots, or to a system root when roots is nil.
type relay struct {
	address  string
	user     string
	password string
	roots    *x509.CertPool
	timeout  time.Duration
}

// A reply is an SMTP reply's code and its text.
type reply struct {
	code int
	text string
}

func (refusal *reply) Error() string {
	return fmt.Sprintf("SMTP error %d: %s", refusal.code, refusal.text)
}

// A timedConnection gives each read and each write its timeout.
type timedConnection struct {
	net.Conn
	timeout time.Duration
}

func (connection timedConnection) Read(buffer []byte) (int, error) {
	connection.SetDeadline(time.Now().Add(connection.timeout))
	return connection.Conn.Read(buffer)
}

func (connection timedConnection) Write(buffer []byte) (int, error) {
	connection.SetWriteDeadline(time.Now().Add(connection.timeout))
	return connection.Conn.Write(buffer)
}

// A queue holds each submitted message in its directory as a message file and an envelope file of
// one name, until the relay has answered for every recipient. It delivers a notice of each
// failure to the store's INBOX under the hostname. A message without a nextAttempt is due.
type queue struct {
	directory   string
	relay       relay
	hostname    string
	store       *store
	now         func() time.Time
	added       chan struct{}
	nextAttempt map[string]time.Time
}

// openQueue creates the directory where it is missing and removes what an earlier process left
// outside the queued messages: each temporary file, and each message file that lacks an envelope file.
func openQueue(directory string, relay relay, hostname string, store *store) (*queue, error) {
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
	return &queue{directory: directory, relay: relay, hostname: hostname, store: store, now: time.Now, added: make(chan struct{}, 1), nextAttempt: map[string]time.Time{}}, nil
}

// offer hands the message to the relay for the envelope's recipients over TLS that verifies the
// relay's certificate for its host name, and returns the error that each recipient met, which is
// nil for a recipient whose copy the relay took. Only a reply to MAIL, RCPT, or DATA becomes a reply.
func (deliveryQueue *queue) offer(queued envelope, messagePath string) map[string]error {
	outcomes := map[string]error{}
	record := func(recipients []string, err error) map[string]error {
		// The text leaves out the enhanced status code (RFC 3463) that begins each line of a reply.
		var answered *textproto.Error
		if errors.As(err, &answered) {
			err = &reply{answered.Code, regexp.MustCompile(`(?m)^[245]\.\d{1,3}\.\d{1,3} `).ReplaceAllString(answered.Msg, "")}
		}
		for _, recipient := range recipients {
			outcomes[recipient] = err
		}
		return outcomes
	}
	host, _, err := net.SplitHostPort(deliveryQueue.relay.address)
	if err != nil {
		return record(queued.Recipients, err)
	}
	dialed, err := net.DialTimeout("tcp", deliveryQueue.relay.address, deliveryQueue.relay.timeout)
	if err != nil {
		return record(queued.Recipients, err)
	}
	defer dialed.Close()
	// net/smtp sends a login only over a *tls.Conn, and the handshake here has verified the relay before it.
	encrypted := tls.Client(timedConnection{dialed, deliveryQueue.relay.timeout}, &tls.Config{RootCAs: deliveryQueue.relay.roots, ServerName: host})
	if err := encrypted.Handshake(); err != nil {
		return record(queued.Recipients, err)
	}
	connection, err := client.NewClient(encrypted, host)
	if err == nil {
		err = connection.Hello(deliveryQueue.hostname)
	}
	if err != nil {
		return record(queued.Recipients, fmt.Errorf("The relay refused the greeting: %v", err))
	}
	if err := connection.Auth(client.PlainAuth("", deliveryQueue.relay.user, deliveryQueue.relay.password, host)); err != nil {
		return record(queued.Recipients, fmt.Errorf("The relay refused the login: %v", err))
	}
	if err := connection.Mail(queued.Sender); err != nil {
		return record(queued.Recipients, err)
	}
	var taken []string
	for _, recipient := range queued.Recipients {
		if err := connection.Rcpt(recipient); err != nil {
			record([]string{recipient}, err)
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
// the earliest later attempt when a message still waits. docs/relay.md gives the order
// of its writes, which keeps every message across a process that stops between two of them.
func (deliveryQueue *queue) sendDue() (time.Duration, bool) {
	entries, err := os.ReadDir(deliveryQueue.directory)
	if err != nil {
		log.Print(err)
		return firstRetry, true
	}
	for _, entry := range entries {
		name, isEnvelope := strings.CutSuffix(entry.Name(), ".envelope")
		if due, scheduled := deliveryQueue.nextAttempt[name]; !isEnvelope || scheduled && due.After(deliveryQueue.now()) {
			continue
		}
		path := filepath.Join(deliveryQueue.directory, name)
		var queued envelope
		encoded, err := os.ReadFile(path + ".envelope")
		if err == nil {
			err = json.Unmarshal(encoded, &queued)
		}
		if err == nil && len(queued.Recipients) > 0 {
			outcomes := deliveryQueue.offer(queued, path+".message")
			age := deliveryQueue.now().Sub(queued.Queued)
			var waiting []string
			for _, recipient := range queued.Recipients {
				var refusal *reply
				switch err := outcomes[recipient]; {
				case err == nil:
				case errors.As(err, &refusal) && refusal.code/100 == 5:
					queued.Failed = append(queued.Failed, failedRecipient{recipient, "The relay refused the message for this recipient: " + err.Error()})
				case age >= lifetime:
					queued.Failed = append(queued.Failed, failedRecipient{recipient, "solomail offered the message to the relay for three days, and the last attempt ended with this error: " + err.Error()})
				default:
					log.Printf("The relay has yet to take the queued message %s: %v", name, err)
					waiting = append(waiting, recipient)
				}
			}
			if len(waiting) < len(queued.Recipients) {
				queued.Recipients = waiting
				err = saveJSON(path+".envelope", queued)
			}
			deliveryQueue.nextAttempt[name] = deliveryQueue.now().Add(min(max(age, firstRetry), 4*time.Hour, lifetime-age))
		}
		if err == nil && len(queued.Recipients) == 0 {
			if len(queued.Failed) > 0 {
				err = deliveryQueue.deliverNotice(name, queued)
			}
			if err == nil {
				err = os.Remove(path + ".envelope")
			}
			if err == nil {
				err = syncDirectory(deliveryQueue.directory)
			}
			if err == nil {
				err = os.Remove(path + ".message")
				delete(deliveryQueue.nextAttempt, name)
			}
		}
		if err != nil {
			log.Print(err)
			deliveryQueue.nextAttempt[name] = deliveryQueue.now().Add(firstRetry)
		}
	}
	earliest, waits := time.Time{}, false
	for _, due := range deliveryQueue.nextAttempt {
		if !waits || due.Before(earliest) {
			earliest, waits = due, true
		}
	}
	return earliest.Sub(deliveryQueue.now()), waits
}

// deliverNotice delivers a notice to INBOX that names each recipient that the queued message failed to
// reach, with the sentence about its failure, above the message's header.
func (deliveryQueue *queue) deliverNotice(name string, queued envelope) error {
	content, err := os.ReadFile(filepath.Join(deliveryQueue.directory, name+".message"))
	if err != nil {
		return err
	}
	_, afterHeader, _ := splitHeader(content)
	notice := fmt.Sprintf("Return-Path: <>\r\nFrom: Mail Delivery System <MAILER-DAEMON@%s>\r\nTo: <%s>\r\nSubject: A message that you sent failed to reach a recipient\r\n"+
		"Date: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-replied\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"+
		"solomail has stopped offering a message that you sent to the relay for the recipients below. Any other recipient of the message is one that the relay took it for.\r\n\r\n",
		deliveryQueue.hostname, queued.Sender, deliveryQueue.now().Format(time.RFC1123Z), name, deliveryQueue.hostname)
	for _, failed := range queued.Failed {
		notice += failed.Recipient + "\r\n" + strings.NewReplacer("\r", " ", "\n", " ").Replace(failed.Sentence) + "\r\n\r\n"
	}
	inbox, err := deliveryQueue.store.mailbox("INBOX")
	if err != nil {
		return err
	}
	_, err = inbox.deliver(strings.NewReader(notice+"The message's header follows.\r\n\r\n"+string(content[:len(content)-len(afterHeader)])), nil, time.Now())
	return err
}
