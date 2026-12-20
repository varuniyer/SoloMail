# Relay

- solomail hands every queued message to one SMTP relay, the host and port that `-relay` names, for all of the message's recipients, the addresses that `-recipients` accepts among them. The relay is the one server that solomail sends mail to.
- Each attempt connects with TLS from the first byte and verifies the relay's certificate against the system's roots and the host name in `-relay`. On that verified connection the standard library's `net/smtp` client logs in with `-relay-user` and the password in the file that `-relay-password` names.
- A 2xx reply to the message ends the queue's work for each recipient that the relay took. A 5xx reply to MAIL or to the message is final for the whole message, and a 5xx reply to RCPT is final for that recipient.
- Every other failure leaves the message queued for another attempt: a 4xx reply, a failed connection, a failed TLS handshake, a refused greeting or login, and a relay that leaves a read or a write waiting for `-timeout`. The waits between the attempts grow with the message's age, and the comment above `firstRetry` in queue.go gives the schedule and the age of the last attempt.
- When a message leaves the queue with a recipient that the relay refused or that the last attempt failed for, solomail delivers one plain text notice to INBOX. The notice names each such recipient with the relay's reply or the last attempt's error, and it carries the message's header.
- solomail saves the relay's answers in the envelope first, then delivers the notice, and then removes the message's files. A process that stops between two of these steps keeps the message, and the next process repeats the step that was in progress.
- At its start solomail offers every queued message to the relay.
