# solomail

solomail is a mail server for one person's mailbox, written in Go. The name states what it serves, mail for one user. Today it receives mail over SMTP, stores each message as a file, serves the mailboxes over IMAP, and hands the messages that its user submits to an SMTP relay. The binary holds solomail's own code and Go's standard library alone, which a step of CI requires, and the tests compare that code with other implementations of SMTP, IMAP, SPF, DKIM, and DMARC.

## Submission

- solomail serves a second listener for the mail that its user sends. The listener speaks TLS from the first byte, as port 465 does (RFC 8314), with the certificate of the SMTP listener.
- It offers AUTH with the PLAIN mechanism (RFC 4954) for one account, whose name is `-user` and whose password has the hash in the file that `-password-hash` names. A login with another name or another password gets a 535 reply, and MAIL before a login gets a 530 reply.
- The MAIL FROM address and the address of the message's one `From` header must each be an address that `-recipients` accepts. Any other message gets a 550 reply.
- It answers 550 to a message that holds a CR or an LF outside of a CRLF, because the relay would receive that byte.
- The limits and the timeouts of the SMTP listener hold here as well. The blocklists, SPF, DKIM, and DMARC apply to the SMTP listener alone.
- It puts a `Received` header before the message, which holds four things: the server's name, the protocol `ESMTPSA`, the TLS version and cipher suite, and the time.
- It signs each message with DKIM, for the domain `-dkim-domain` under the selector `-dkim-selector`, with the RSA or Ed25519 key in the file that `-dkim-key` names, and with relaxed canonicalization of the header and the body. The signature covers the header fields that `signedHeaderNames` in dkim.go lists.
- It answers 250 once the disk holds the signed message and its envelope in the queue.

## IMAP

- solomail serves the mailboxes over IMAP4rev1 (RFC 3501) through its own server on `net` and `crypto/tls`. Its listener takes TLS connections as the submission listener does.
- Its capabilities are `IMAP4rev1 AUTH=PLAIN SASL-IR LITERAL+ IDLE NAMESPACE UIDPLUS MOVE UNSELECT CHILDREN SPECIAL-USE ID ENABLE`. ENABLE answers with an empty ENABLED list.
- LOGIN and AUTHENTICATE with the PLAIN mechanism take the account of the submission listener. Each failed login waits two seconds for its answer, the third one ends the connection, and so does the 31st command before a login.
- A command's lines and literals may hold 65,536 bytes together, and a logged-in client's APPEND may hold `-message-bytes` more. A synchronizing literal past that gets a NO reply with `[TOOBIG]`, and a larger LITERAL+ literal ends the connection, because its bytes are already on their way. The server reads a literal's bytes as data, whatever they hold.
- It speaks with `-imap-connections` clients at a time and greets each further one with BYE. A connection ends after `-timeout` without a command before its login, after `-timeout` or 30 minutes afterwards, whichever is longer, and when a literal takes longer than `-message-timeout`.
- The mailboxes are `INBOX`, the ones that the client creates, and `Archive`, `Drafts`, `Junk`, `Sent`, and `Trash`, which solomail creates at each start and lists with their special-use attributes (RFC 6154). A dot separates the levels of a name. A name holds printable ASCII without `/`, `\`, `*`, and `%`, in at most 255 bytes, with a character on each side of every dot, and `queue` names the queue. CREATE answers NO to every other name.
- CREATE also creates the mailboxes above a name. DELETE answers NO for `INBOX` and for a mailbox with mailboxes below it. RENAME moves the mailboxes below a name with it and answers NO for `INBOX`. A mailbox that takes a deleted one's name takes a larger UIDVALIDITY.
- Every mailbox counts as subscribed: LSUB answers as LIST does, and SUBSCRIBE and UNSUBSCRIBE change nothing.
- FETCH returns FLAGS, UID, INTERNALDATE, RFC822.SIZE, ENVELOPE, BODY, BODYSTRUCTURE, the RFC822 items, and `BODY[...]` with each section of RFC 3501 and with partial ranges. The server reads a message's MIME structure itself, down to 20 levels, and a message that breaks the grammar still gets an answer in IMAP's.
- STORE keeps the five system flags and up to 100 flags for each message, keywords among them. Each mailbox reports `0 RECENT`.
- SEARCH takes the keys of RFC 3501 in US-ASCII and UTF-8. A key for text matches a field's value as the message holds it and as RFC 2047 decodes it, whatever the letters' case.
- COPY makes a hard link to the message's file, and MOVE (RFC 6851) removes the message from its mailbox after that. APPEND, COPY, and MOVE answer with the UIDs of UIDPLUS (RFC 4315).
- A session learns of each change that another session or a delivery makes to its mailbox: at the end of its next command, or at once during IDLE (RFC 2177). It learns of removed messages after every command other than a FETCH, STORE, or SEARCH by sequence number, as RFC 3501 section 7.4.1 requires.
- A message that the user submits reaches the relay alone. The mail client saves its own copy in `Sent` with APPEND.

## Relay

- solomail hands every queued message to one SMTP relay, the host and port that `-relay` names, for all of the message's recipients, the addresses that `-recipients` accepts among them. The relay is the one server that solomail sends mail to.
- Each attempt connects with TLS from the first byte and verifies the relay's certificate against the system's roots and the host name in `-relay`. On that verified connection the standard library's `net/smtp` client logs in with `-relay-user` and the password in the file that `-relay-password` names.
- A 2xx reply to the message ends the queue's work for each recipient that the relay took. A 5xx reply to MAIL or to the message is final for the whole message, and a 5xx reply to RCPT is final for that recipient.
- Every other failure leaves the message queued for another attempt: a 4xx reply, a failed connection, a failed TLS handshake, a refused greeting or login, and a relay that leaves a read or a write waiting for `-timeout`. The waits between the attempts grow with the message's age, and the comment above `firstRetry` in queue.go gives the schedule and the age of the last attempt.
- When a message leaves the queue with a recipient that the relay refused or that the last attempt failed for, solomail delivers one plain text notice to INBOX. The notice names each such recipient with the relay's reply or the last attempt's error, and it carries the message's header.
- solomail saves the relay's answers in the envelope first, then delivers the notice, and then removes the message's files. A process that stops between two of these steps keeps the message, and the next process repeats the step that was in progress.
- At its start solomail offers every queued message to the relay.

## Running it

```
solomail hash < password > password-hash
solomail -data /var/lib/solomail -hostname mail.example.org -recipients 'me@example.org, example.net' \
    -certificate certificate.pem -key key.pem -user me -password-hash password-hash \
    -dkim-domain example.org -dkim-selector selector -dkim-key dkim-key.pem \
    -relay smtp.example.net:465 -relay-user me@example.org -relay-password relay-password
```

The file of `-dkim-key` holds the private key as PKCS #8 in PEM, as `openssl genpkey` writes it.

`solomail hash` reads a password from standard input and prints its hash. The standard library's `crypto/pbkdf2` derives the hash with PBKDF2-HMAC-SHA-256 from a random salt of 16 bytes. It runs 600,000 iterations, the count of [OWASP's Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). The printed line names the algorithm, the count, the salt, and the derived key. Each login derives the key again and compares the two keys in constant time. solomail serves SMTP on `127.0.0.1:2525`, which `-listen` changes, and submission on `127.0.0.1:4650`, which `-submission-listen` changes. These flags set its limits and checks:

- `-message-bytes` sets the size of the largest message, and starts at 50 MB.
- `-recipient-limit` sets the number of recipients of one message, and starts at 100.
- `-blocklists` names DNS blocklist zones, separated by commas, and starts empty.
- `-imap-listen` sets the address of the IMAP listener, and starts at `127.0.0.1:9930`.
- `-imap-connections` sets the number of IMAP clients at a time, and starts at 50.
- `-timeout` sets the wait for a client's command, for a reply's write, and for the relay, and starts at five minutes.
- `-message-timeout` sets the wait for a whole message after DATA, and starts at 30 minutes.

## Storage

Each mailbox is a directory under the data directory. Each message is one file in its mailbox's directory, named by its UID in decimal. The directory's `.solomail.json` holds the mailbox's UIDVALIDITY, which is the time of the mailbox's creation in seconds or the number after the newest UIDVALIDITY of the process, whichever is larger, the UID of the next message, and each message's UID, flags, internal date, and size. UIDs start at 1 and rise with each message. When solomail opens a mailbox, the state keeps the messages whose files the directory holds, and it gains each other file that a UID names, with the file's modification time as the internal date.

A delivery writes the message to a file in the mailbox's directory whose name starts with `.temporary-` and syncs it, saves a state that holds the new message and the next UID, renames the file to its UID, and syncs the directory. The state changes through a synced rename as well, so each UID names one message for the mailbox's whole life. A process that stops in the middle of a delivery leaves that file behind, and the next process removes each such file when it opens the mailbox. A process that stops after it saved the state leaves a message without a file, which the next opening drops. An APPEND, a COPY, and a MOVE store their messages as a delivery does, and an expunge removes the files before it saves the state.

Each process holds a mailbox's state in memory and writes the whole file once for each command that changes it, under the mailbox's lock, which deliveries and IMAP sessions share. On a mailbox of 5,000 messages on the development machine, `BenchmarkIMAPMailboxOf5000Messages` measured about 0.3 ms for SELECT, 3 ms for `FETCH 1:* FLAGS`, and 2 ms for a STORE that changes one flag and writes the file.

The `queue` directory under the data directory holds each submitted message as two files with one random name. The file that ends in `.message` holds the message under its `Received` header and its DKIM signature, and the file that ends in `.envelope` holds JSON: the MAIL FROM address, the RCPT addresses that the message still waits to reach, the time of the submission, and a sentence about each recipient that failed. solomail syncs the message's file first and then gives the envelope's file its name through a synced rename, so a queued message is one whose envelope has its name.

## Builds and releases

Each run of the GitHub workflow takes the newest version of every module before it tests or builds, and the workflow runs on each push to `main`. A request to GitHub's API also starts a run. Go's checksum database checks each module it downloads. go.mod's `toolchain` line pins the Go release, which the workflow sets as `GOTOOLCHAIN`. The same build on your machine takes three commands:

```
go get -u -t ./...
go mod tidy
CGO_ENABLED=0 go build -trimpath -buildvcs=false
```

A release holds a static binary for Linux on arm64 and on amd64, the go.mod and go.sum that its build resolved, and a build provenance attestation for all four files. A checkout of the release's tag with those two files in place of its own builds the same binaries under the build command above, with `GOOS=linux`, `GOARCH` set to the architecture, and `GOTOOLCHAIN` set to go.mod's toolchain.

`system-calls/arm64` and `system-calls/amd64` list the system calls that solomail's code reaches on each architecture, as the `go-operations` command of [confined](https://github.com/varuniyer/confined) prints them. The workflow prints both lists again after it updates the modules and fails with the difference when one has changed. A module update that makes solomail reach a new system call therefore waits for a commit that changes the list, and its diff shows which calls arrived. With a checkout of confined beside solomail's, these commands write the lists:

```
(cd ../confined/generator && go install ./go-operations)
for architecture in arm64 amd64; do
    CGO_ENABLED=0 GOARCH=$architecture "$(go env GOPATH)/bin/go-operations" . > system-calls/$architecture
done
```

## Tests

`go test` sends mail to both listeners over loopback with the standard library's `net/smtp` client, with [go-smtp](https://github.com/emersion/go-smtp)'s client, and with lines that the test writes itself, and reads the mailbox's directory and the queue's. Its relay is a go-smtp server in the test that records each login and each message, and the test sets the queue's clock. `client-tests/swaks.sh` sends mail to the binary with [swaks](https://github.com/jetmore/swaks), in plain text and over STARTTLS, and submits a message with a login over TLS, which a second solomail takes as the first one's relay.

The IMAP tests send each command as lines over loopback, with the cases that a hostile client can send among them, and compare the answers to FETCH and SEARCH with those of [go-imap](https://github.com/emersion/go-imap)'s memory server through go-imap's client. `FuzzParseCommand` and `FuzzIMAPSession` give the command parser and a logged-in session generated bytes. `client-tests/mbsync.sh` synchronizes two Maildir trees through the binary with [isync](https://isync.sourceforge.io/)'s mbsync. `client-tests/imaptest.sh` builds Dovecot's [imaptest](https://github.com/dovecot/imaptest) in a Debian container, runs its scripted tests, and then runs ten clients for 20 seconds. The script lists the scripted commands that fail and gives the three reasons above the list.

The SPF check runs the 203 cases of the RFC 7208 test suite, release 2014.04, which `testdata/rfc7208-tests.json` holds as JSON under the BSD license in `testdata/rfc7208-tests.LICENSE`. The test also generates 20,000 zones and requires the result that [blitiri.com.ar/go/spf](https://blitiri.com.ar/git/r/spf/), a module of the test alone, returns for each.

The DKIM tests verify [go-msgauth](https://github.com/emersion/go-msgauth)'s signatures with solomail's verifier and solomail's signatures with go-msgauth's, and they require the two verifiers to agree on 6,000 generated messages, most of them changed after the signature. The DMARC test lists the Organizational Domain that the tree walk finds beside the one that [publicsuffix](https://pkg.go.dev/golang.org/x/net/publicsuffix) returns, for the examples of RFC 9989 and for the cases where the two differ.

## Documentation

- [Receiving mail](docs/receiving-mail.md) covers the SMTP listener, its limits, the blocklists, and the SPF, DKIM, and DMARC checks.
