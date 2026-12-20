# solomail

solomail is a mail server for one person's mailbox, written in Go. The name states what it serves, mail for one user. Today it receives mail over SMTP, stores each message as a file, serves the mailboxes over IMAP, and hands the messages that its user submits to an SMTP relay. The binary holds solomail's own code and Go's standard library alone, which a step of CI requires, and the tests compare that code with other implementations of SMTP, IMAP, SPF, DKIM, and DMARC.

## Documentation

- [Receiving mail](docs/receiving-mail.md) covers the SMTP listener, its limits, the blocklists, and the SPF, DKIM, and DMARC checks.
- [Submission](docs/submission.md) covers the listener for the mail that the user sends and the DKIM signature of that mail.
- [IMAP](docs/imap.md) covers the IMAP listener, its capabilities, its limits, and its commands.
- [Relay](docs/relay.md) covers the attempts to hand a queued message to the relay and the notice of a failure.
- [Running it](docs/running.md) shows the command with every flag that it requires, the password hash, and the flags that set limits.
- [Storage](docs/storage.md) describes the files of the mailboxes and of the queue.
- [Builds and releases](docs/builds-and-releases.md) covers the workflow, the releases, and the system call lists.
- [Tests](docs/tests.md) names what each test compares the code with.
