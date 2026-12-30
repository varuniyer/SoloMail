# Submission

- SoloMail serves a second listener for the mail that its user sends. The listener speaks TLS from the first byte, as port 465 does (RFC 8314), with the certificate of the SMTP listener, unless `-tls-ended-by-proxy` is set (see [Running it](running.md)).
- It offers AUTH with the PLAIN mechanism (RFC 4954) for one account, whose name is `-user` and whose password has the hash in the file that `-password-hash` names. A login with another name or another password gets a 535 reply, and MAIL before a login gets a 530 reply.
- The MAIL FROM address and the address of the message's one `From` header must each be an address that `-recipients` accepts. Any other message gets a 550 reply.
- It answers 550 to a message that holds a CR or an LF outside of a CRLF, because the relay would receive that byte.
- The limits and the timeouts of the SMTP listener hold here as well, apart from `-smtp-connections`, which counts the SMTP listener's clients alone. The blocklists, SPF, DKIM, and DMARC apply to the SMTP listener alone.
- It puts a `Received` header before the message, which holds four things: the server's name, the protocol `ESMTPSA`, the TLS version and cipher suite where the server ended the TLS itself, and the time.
- It signs each message with DKIM, for the domain `-dkim-domain` under the selector `-dkim-selector`, with the RSA or Ed25519 key in the file that `-dkim-key` names, and with relaxed canonicalization of the header and the body. The signature covers the header fields that `signedHeaderNames` in dkim.go lists.
- It answers 250 once the disk holds the signed message and its envelope in the queue.
