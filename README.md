# SoloMail

<p><img src="docs/logo.svg" alt="The logo shows the Go gopher in a mail carrier cap holding a sealed envelope." height="220"></p>

<sub>[Renée French](https://reneefrench.blogspot.com/) designed the Go gopher, and [Takuya Ueda](https://github.com/golang-samples/gopher-vector) vectorized it ([CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)). I moved its paws and added the cap and the envelope.</sub>

SoloMail is a mail server for one person's mailbox, written in Go. The name states what it serves, mail for one user. Today it receives mail over SMTP, stores each message as a file, serves the mailboxes over IMAP, and hands the messages that its user submits to an SMTP relay. It publishes an MTA-STS policy and a DANE TLSA record, so senders can require TLS and pin the certificate's key. A second program, `report-server`, turns the DMARC and TLS reports that other servers send into a page of charts, sources, and failures (see [DMARC and TLS reports](docs/reports.md)). Each binary holds SoloMail's own code, my DNS-01-certificates and PBKDF2-passwords packages, and Go's standard library alone, which one of the checks in [Builds](docs/builds.md) confirms, and the tests compare that code with other implementations of SMTP, IMAP, SPF, DKIM, and DMARC.

## Quickstart

These steps start a server on loopback, deliver one message to it, and read the message over IMAP. They take Go, openssl, and curl.

1. Build the binary:

```
go build -o solomail
```

2. Make a certificate for `localhost`, a DKIM key, and the hash of a password that you type at the prompt of `solomail hash`, which hides the typed characters:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout key.pem -out certificate.pem
openssl genpkey -algorithm ed25519 -out dkim-key.pem
./solomail hash > password-hash
```

3. Start the server. The relay's flags are placeholders here, because the server connects to its relay only for a submitted message (see [Running it](docs/running.md) for the command with a real relay):

```
echo unused > relay-password
./solomail -data-directory data -hostname mail.example.org -recipients me@example.org \
    -certificate certificate.pem -certificate-key key.pem -user me -password-hash password-hash \
    -dkim-domain example.org -dkim-selector selector -dkim-key dkim-key.pem \
    -relay smtp.example.net:465 -relay-user me@example.org -relay-password relay-password
```

4. In a second terminal, deliver a message to the SMTP listener:

```
printf 'From: sender@client.invalid\r\nTo: me@example.org\r\nSubject: a first message\r\n\r\nA line of text.\r\n' > message
curl --ssl-reqd --cacert certificate.pem --mail-from sender@client.invalid --mail-rcpt me@example.org \
    --upload-file message smtp://localhost:2525
```

5. Read the message over IMAP. curl asks for the password of step 2:

```
curl --cacert certificate.pem --user me 'imaps://localhost:9930/INBOX;UID=1'
```

## Documentation

- [Receiving mail](docs/receiving-mail.md) covers the SMTP listener, its limits, the blocklists, and the SPF, DKIM, and DMARC checks.
- [Submission](docs/submission.md) covers the listener for the mail that the user sends and the DKIM signature of that mail.
- [Spam filter](docs/spam-filter.md) covers the statistical filter that files a delivery in `INBOX` or in `Junk`: its score, its tokens, its training, and its state file.
- [IMAP](docs/imap.md) covers the IMAP listener, its capabilities, its limits, and its commands.
- [DNS records](docs/dns-records.md) covers `solomail dns`, which writes the server's DNS records to deSEC and creates the server's deSEC token.
- [Certificates](docs/certificates.md) covers the two sources of the TLS certificate, the ACME client, the renewals, and the TLSA record.
- [MTA-STS](docs/mta-sts.md) covers the policy that tells senders to require TLS, the listeners that serve it, and the id of its DNS record.
- [Web Key Directory](docs/web-key-directory.md) covers the optional publication of an OpenPGP public key.
- [DMARC and TLS reports](docs/reports.md) covers `report-server`, what its page shows, and what to do about each result.
- [Relay](docs/relay.md) covers the attempts to hand a queued message to the relay and the notice of a failure.
- [Running it](docs/running.md) shows the command with every flag that it requires, the password hash, and the flags that set limits.
- [Storage](docs/storage.md) describes the files of the mailboxes and of the queue.
- [Builds](docs/builds.md) covers the Go release, the modules, and the checks.
- [Tests](docs/tests.md) names what each test compares the code with.
