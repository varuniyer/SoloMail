#!/bin/bash
# Sends mail with swaks to the imaild binary that the first argument names, over STARTTLS that swaks
# verifies against the server's certificate, and fails unless the INBOX holds exactly the accepted message.
set -euo pipefail
imaild=$(realpath "$1")
work=$(mktemp -d)
trap 'kill $server; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$work/key.pem" -out "$work/certificate.pem" 2> /dev/null
"$imaild" -listen 127.0.0.1:2526 -data "$work/data" -hostname mail.example.org -recipients 'me@example.org, example.net' \
    -certificate "$work/certificate.pem" -key "$work/key.pem" &
server=$!
until (exec 3<> /dev/tcp/127.0.0.1/2526) 2> /dev/null; do
    sleep 0.1
done
send() {
    swaks --server localhost --port 2526 -4 --helo client.example --from sender@example.com --to "$1" --body "$2" \
        --tls --tls-verify --tls-ca-path "$work/certificate.pem"
}

send Anyone@Example.NET 'a line from swaks'
grep -q '^Received: from client.example (127.0.0.1:[0-9]*) by mail.example.org with ESMTPS (TLS' "$work/data/INBOX/1"
grep -q 'a line from swaks' "$work/data/INBOX/1"

# swaks exits with status 24 when the server refuses every recipient.
status=0
send other@example.org 'a refused line' || status=$?
test "$status" = 24
test "$(ls "$work/data/INBOX")" = 1
echo "swaks delivered one message and was refused one"
