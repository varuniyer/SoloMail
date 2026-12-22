#!/bin/bash
# Synchronizes two Maildir trees with the solomail binary that the first argument names, through
# isync's mbsync, and fails unless a message, a mailbox, a flag, and a deletion that one tree
# gains each reach the server's data directory and the other tree.
set -euo pipefail
solomail=$(realpath "$1")
source "$(dirname "$0")/start-servers.sh"
port=9931
printf 'a-password-of-the-test' > "$work/me-password"
# The relay is a closed port, because the test submits no message.
serve me -listen 127.0.0.1:2528 -submission-listen 127.0.0.1:4653 -imap-listen "127.0.0.1:$port" -data-directory "$work/data" -hostname mail.example.org -recipients me@example.org \
    -relay localhost:1 -relay-user unused -relay-password "$work/me-password" -dkim-domain example.org
await "$port"
# synchronize takes the name of the tree that mbsync synchronizes with the server.
synchronize() {
    printf '%s\n' "IMAPAccount server" "Host localhost" "Port $port" "User me" "PassCmd \"cat $work/me-password\"" "SSLType IMAPS" "CertificateFile $work/certificate.pem" "" \
        "IMAPStore server" "Account server" "" "MaildirStore tree" "Path $work/$1/" "Inbox $work/$1/INBOX" "SubFolders Verbatim" "" \
        "Channel both" "Far :server:" "Near :tree:" "Patterns *" "Create Both" "Expunge Both" "SyncState *" > "$work/mbsyncrc"
    mbsync --config "$work/mbsyncrc" --all --quiet
}
mkdir -p "$work"/first/{INBOX,Lists/Go}/{cur,new,tmp} "$work/second"
printf 'From: someone@example.com\nTo: me@example.org\nSubject: to the INBOX\n\nA line of text.\n' | tee "$work/first/INBOX/new/1.example" > "$work/to-inbox"
printf 'From: list@example.com\nSubject: to a mailbox below another\n\nA second line.\n' | tee "$work/first/Lists/Go/new/2.example" > "$work/to-mailbox-below"

# mbsync adds an X-TUID field to each message that it sends, and the server keeps each line's CRLF.
# The first connection of each run goes to ::1, where no listener answers, and mbsync reports it.
synchronize first
test "$(tr -d '\r' < "$work/data/INBOX/1" | grep -v '^X-TUID: ')" = "$(cat "$work/to-inbox")"
test "$(tr -d '\r' < "$work/data/Lists.Go/1" | grep -v '^X-TUID: ')" = "$(cat "$work/to-mailbox-below")"
synchronize second
inbox=("$work"/second/INBOX/*/*)
test "$(grep -v '^X-TUID: ' "${inbox[0]}")" = "$(cat "$work/to-inbox")"
test "$(grep -v '^X-TUID: ' "$work"/second/Lists/Go/*/*)" = "$(cat "$work/to-mailbox-below")"
test -d "$work/second/Archive" -a -d "$work/first/Trash"

# The second tree marks its INBOX's message as seen and flagged, which Maildir writes in the file's name.
mv "${inbox[0]}" "$work/second/INBOX/cur/$(basename "${inbox[0]}" | cut -d : -f 1):2,FS"
synchronize second
grep -q '"Flags":\["\\\\Flagged","\\\\Seen"\]' "$work/data/INBOX/.solomail.json"
synchronize first
ls "$work/first/INBOX/cur" | grep -q ':2,FS$'

# The first tree deletes the message of the mailbox below another.
rm "$work"/first/Lists/Go/*/*
synchronize first
test -z "$(ls "$work/data/Lists.Go")"
synchronize second
test -z "$(find "$work/second/Lists/Go" -type f -name "*example*")"
test "$(ls "$work/data/INBOX")" = 1
echo "mbsync carried a message, a mailbox, two flags, and a deletion between two Maildir trees through the server"
