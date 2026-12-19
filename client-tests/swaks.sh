#!/bin/bash
# Sends mail with swaks to the imaild binary that the first argument names, in plain text and over
# STARTTLS that swaks verifies against the server's certificate, and fails unless the INBOX holds
# exactly the message that swaks sent over STARTTLS to an accepted recipient. It then submits a
# message over TLS with the user's login and fails unless the queue holds it under a DKIM signature.
set -euo pipefail
imaild=$(realpath "$1")
work=$(mktemp -d)
trap 'kill $server; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$work/key.pem" -out "$work/certificate.pem" 2> /dev/null
# The hash's prefix names bcrypt's version 2a and the cost 12.
"$imaild" hash <<< 'a password of the test' > "$work/password-hash"
test "$(cut -c 1-7 "$work/password-hash")" = '$2a$12$'
openssl genpkey -algorithm ed25519 -out "$work/dkim-key.pem"
# The relay is a closed port, so the submitted message stays in the queue.
echo 'a password of the relay' > "$work/relay-password"
"$imaild" -listen 127.0.0.1:2526 -submission-listen 127.0.0.1:4651 -data "$work/data" -hostname mail.example.org -recipients 'me@example.org, example.net' \
    -user me -password-hash "$work/password-hash" -relay localhost:1 -relay-user relay-user -relay-password "$work/relay-password" -dkim-domain example.org -dkim-selector selector -dkim-key "$work/dkim-key.pem" -certificate "$work/certificate.pem" -key "$work/key.pem" &
server=$!
until (exec 3<> /dev/tcp/127.0.0.1/2526) 2> /dev/null; do
    sleep 0.1
done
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
grep -q '^Authentication-Results: mail.example.org; spf=none smtp.mailfrom=client.invalid; dkim=none ; dmarc=none header.from=client.invalid' "$work/data/INBOX/1"
grep -q 'a line from swaks' "$work/data/INBOX/1"

# swaks exits with status 24 when the server refuses every recipient.
send other@example.org 'a refused line' "${encryption[@]}"
test "$status" = 24
test "$(ls "$work/data/INBOX")" = 1

swaks --server localhost --port 4651 -4 --tls-on-connect --tls-verify --tls-ca-path "$work/certificate.pem" --auth PLAIN --auth-user me --auth-password 'a password of the test' \
    --from me@example.org --to someone@client.invalid --body 'a submitted line'
envelope=("$work"/data/queue/*.envelope)
grep -q '^{"Sender":"me@example.org","Recipients":\["someone@client.invalid"\],' "${envelope[0]}"
grep -q '^Received: by mail.example.org with ESMTPSA (TLS' "${envelope[0]%.envelope}.message"
grep -q '^DKIM-Signature: a=ed25519-sha256;' "${envelope[0]%.envelope}.message"
grep -q ' d=example.org;' "${envelope[0]%.envelope}.message"
grep -q 'a submitted line' "${envelope[0]%.envelope}.message"
echo "swaks delivered one message over STARTTLS, was refused two, and submitted one"
