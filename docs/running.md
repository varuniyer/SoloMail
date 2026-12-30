# Running it

```
solomail hash > password-hash
solomail -data-directory /var/lib/solomail -hostname mail.example.org -recipients 'me@example.org, example.net' \
    -certificate certificate.pem -certificate-key key.pem -user me -password-hash password-hash \
    -dkim-domain example.org -dkim-selector selector -dkim-key dkim-key.pem \
    -relay smtp.example.net:465 -relay-user me@example.org -relay-password relay-password
```

The file of `-dkim-key` holds the private key as PKCS #8 in PEM, as `openssl genpkey` writes it. `-desec-token` in place of `-certificate` and `-certificate-key` makes SoloMail obtain its certificate itself (see [Certificates](certificates.md)).

`solomail hash` prompts on standard error, reads a password from the terminal with the echo off, as `solomail dns` reads its token (see [DNS records](dns-records.md)), and prints the password's hash. It stops with an error when its standard input is something other than a terminal, and a signal turns the echo on again. My PBKDF2-passwords package reads the password and derives the hash, through the standard library's `crypto/pbkdf2`, with PBKDF2-HMAC-SHA-256 from a random salt of 16 bytes. It runs 600,000 iterations, the count of [OWASP's Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). The printed line names the algorithm, the count, the salt, and the derived key. Each login derives the key again and compares the two keys in constant time. SoloMail serves SMTP on `127.0.0.1:2525`, which `-listen` changes, and submission on `127.0.0.1:4650`, which `-submission-listen` changes. These flags set its limits and checks:

- `-message-bytes` sets the size of the largest message, and starts at 50 MB.
- `-recipient-limit` sets the number of recipients of one message, and starts at 100.
- `-blocklists` names DNS blocklist zones, separated by commas or spaces, and starts empty.
- `-spam-filter=false` turns the spam filter off (see [Spam filter](spam-filter.md)).
- `-imap-listen` sets the address of the IMAP listener, and starts at `127.0.0.1:9930`.
- `-listen`, `-submission-listen`, `-imap-listen`, and `-mta-sts-listen` also take `fd/N`, which serves on the listening stream socket, TCP or Unix, that SoloMail inherits from its parent process as descriptor `N`. An init that creates two Unix sockets and passes them as descriptors 3 and 4 starts SoloMail with `-submission-listen fd/3 -imap-listen fd/4`. SoloMail stops at its start when the descriptor is something other than a stream socket, and when two flags name one descriptor. An init that binds port 25 itself passes SMTP its socket the same way, so SoloMail needs no capability for the port. The socket file's owner and mode decide which processes can connect to a Unix socket.
- `-tls-ended-by-proxy` serves submission and IMAP without TLS, for a proxy on the same machine that ends TLS under a name of its own, such as `tailscale serve --tls-terminated-tcp`. Each of the two listeners must then be on a Unix socket or on a loopback IP address, or SoloMail stops at its start. Port 25 keeps STARTTLS with SoloMail's certificate.
- `-smtp-connections` sets the number of SMTP clients at a time (see [Receiving mail](receiving-mail.md)). It takes at least 1 and starts at 50.
- `-large-message-count` sets the number of messages of more than 1 MiB that the server holds at a time (see [Receiving mail](receiving-mail.md)). It takes at least 1 and starts at 2.
- `-timeout` sets the wait for a client's command, for a reply's write, and for the relay, and starts at five minutes.
- `-message-timeout` sets the wait for a whole message after DATA, and starts at 30 minutes.
