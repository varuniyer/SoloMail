#!/bin/bash
# Sends mail with swaks to the solomail binary that the first argument names and fails unless the
# INBOX holds exactly the message that swaks sent over verified STARTTLS to an accepted recipient,
# and unless a second solomail, the first one's relay, takes the message that swaks submits with a login.
set -euo pipefail
solomail=$(realpath "$1")
source "$(dirname "$0")/start-servers.sh"
# The relay is an solomail whose own relay is a closed port, so each message that it takes stays in its queue.
echo 'a password of the relay' > "$work/relay-user-password"
serve relay-user -listen 127.0.0.1:2527 -submission-listen 127.0.0.1:4652 -imap-listen 127.0.0.1:9932 -data-directory "$work/relay-data" -hostname relay.example.net -recipients me@example.org \
    -relay localhost:1 -relay-user unused -relay-password "$work/relay-user-password" -dkim-domain example.net
echo 'a password of the test' > "$work/me-password"
# SSL_CERT_FILE names the roots that Go trusts, so the server verifies the relay against the test's certificate.
SSL_CERT_FILE="$work/certificate.pem" serve me -listen 127.0.0.1:2526 -submission-listen 127.0.0.1:4651 -data-directory "$work/data" -hostname mail.example.org -recipients 'me@example.org, example.net' \
    -relay localhost:4652 -relay-user relay-user -relay-password "$work/relay-user-password" -dkim-domain example.org
# The hash's prefix names its algorithm and its iteration count.
test "$(cut -d '$' -f 1-3 "$work/me-password-hash")" = '$pbkdf2-sha256$i=600000'
await 2526 4651 4652
# The sender's domain is under .invalid, for which DNS holds no record, so SPF and DMARC find none.
# send passes its arguments after the second to swaks and stores swaks's exit status.
send() {
    status=0
    swaks --server localhost --port 2526 -4 --helo client.example --from sender@client.invalid --to "$1" --body "$2" "${@:3}" || status=$?
}
encryption=(--tls --tls-verify --tls-ca-path "$work/certificate.pem")

# swaks exits with status 23 when the server refuses MAIL.
send me@example.org 'a line in plain text'
test "$status" = 23
test -z "$(ls "$work/data/INBOX")"

send Anyone@Example.NET 'a line from swaks' "${encryption[@]}"
test "$status" = 0
test "$(head -n 2 "$work/data/INBOX/1")" = $'Return-Path: <sender@client.invalid>\r\nDelivered-To: Anyone@Example.NET\r'
grep -q '^Received: from client.example (127.0.0.1:[0-9]*) by mail.example.org with ESMTPS (TLS' "$work/data/INBOX/1"
grep -q '^Authentication-Results: mail.example.org; spf=none smtp.mailfrom=client.invalid; dkim=none; dmarc=none header.from=client.invalid' "$work/data/INBOX/1"
grep -q 'a line from swaks' "$work/data/INBOX/1"

# swaks exits with status 24 when the server refuses every recipient.
send other@example.org 'a refused line' "${encryption[@]}"
test "$status" = 24
test "$(ls "$work/data/INBOX")" = 1

swaks --server localhost --port 4651 -4 --helo client.example --tls-on-connect --tls-verify --tls-ca-path "$work/certificate.pem" --auth PLAIN --auth-user me --auth-password 'a password of the test' \
    --from me@example.org --to someone@client.invalid --body 'a submitted line'
until test -z "$(ls "$work/data/queue")"; do
    sleep 0.1
done
envelope=("$work"/relay-data/queue/*.envelope)
grep -q '^{"Sender":"me@example.org","Recipients":\["someone@client.invalid"\],' "${envelope[0]}"
relayed=${envelope[0]%.envelope}.message
test "$(head -n 1 "$relayed" | cut -d ' ' -f 1-5)" = 'Received: by relay.example.net with ESMTPSA'
grep -q '^Received: by mail.example.org with ESMTPSA (TLS' "$relayed"
grep -q '^DKIM-Signature: a=ed25519-sha256;' "$relayed"
grep -q ' d=example.org;' "$relayed"
grep -q 'a submitted line' "$relayed"
test "$(ls "$work/data/INBOX")" = 1
echo "swaks delivered one message over STARTTLS, was refused two, and submitted one that reached the relay"
