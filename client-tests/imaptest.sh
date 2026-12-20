#!/bin/bash
# Runs Dovecot's imaptest against the solomail binary that the first argument names, in a Debian
# container as root. It builds imaptest's newest release and the Dovecot of that release, runs the
# scripted tests, which may fail only as the list below says, and then ten clients for 20 seconds.
set -euo pipefail
solomail=$(realpath "$1")
apt-get update --quiet > /dev/null
DEBIAN_FRONTEND=noninteractive apt-get install --yes --quiet --no-install-recommends ca-certificates git build-essential automake autoconf libtool pkg-config gettext bison flex \
    libssl-dev zlib1g-dev python3 wget openssl > /dev/null
source "$(dirname "$0")/serve.sh"
port=9931
printf 'a-password-of-the-test' > "$work/me-password"
# The relay is a closed port, because the test submits no message.
serve me -listen 127.0.0.1:2528 -submission-listen 127.0.0.1:4653 -imap-listen "127.0.0.1:$port" -data "$work/data" -hostname mail.example.org -recipients me@example.org \
    -relay localhost:1 -relay-user unused -relay-password "$work/me-password" -dkim-domain example.org
await "$port"
tags=$(git ls-remote --tags --refs --sort=-version:refname https://github.com/dovecot/imaptest.git '[0-9]*')
release=$(head -n 1 <<< "$tags" | cut -d / -f 3)
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$release" https://github.com/dovecot/core.git "$work/core"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$release" https://github.com/dovecot/imaptest.git "$work/imaptest"
# The build omits debugging information, which takes most of its disk space.
(cd "$work/core" && ./autogen.sh && ./configure --without-shared-libs --disable-dependency-tracking CFLAGS='-O0 -g0' && make --jobs "$(nproc)") > "$work/build.log" 2>&1 || {
    tail -n 50 "$work/build.log"
    exit 1
}
(cd "$work/imaptest" && ./autogen.sh && ./configure --with-dovecot="$work/core" && make --jobs "$(nproc)") > "$work/build.log" 2>&1 || {
    tail -n 50 "$work/build.log"
    exit 1
}
run() {
    "$work/imaptest/src/imaptest" host=127.0.0.1 port="$port" ssl ssl_ca_file="$work/certificate.pem" user=me pass="$(< "$work/me-password")" "$@"
}
cd "$work"

# Each line below is a test group and a command that fails there, for one of three reasons.
# solomail reports 0 RECENT and finds every message OLD, takes every mailbox as subscribed, and
# matches SEARCH FROM against a field's text as the message holds it, with its comments.
expected='copy: fetch 1:3 (flags internaldate)
copy: fetch 4 (flags internaldate)
copy: noop
copy: noop
search-addresses: search from user-from@domain.org
search-flags: search new
search-flags: search old
search-flags: search recent
select: examine $mailbox
select: select $mailbox
select: status $mailbox (messages recent uidnext uidvalidity unseen)
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}%
subscribe: lsub "" $mailbox${sep}*'
status=0
run test="$work/imaptest/src/tests" > "$work/scripted.log" 2>&1 || status=$?
failed=$(awk '/^\*\*\* Test /{group = $3} /^ - Command/{sub(/^ - Command( \(tag [0-9.]+\))?: /, ""); print group ": " $0}' "$work/scripted.log" | LC_ALL=C sort)
if test "$status" != 2 -o "$failed" != "$expected"; then
    cat "$work/scripted.log"
    exit 1
fi
tail -n 3 "$work/scripted.log"

run mbox="$work/imaptest/src/tests/default.mbox" clients=10 secs=20 > "$work/stress.log" 2>&1 || {
    cat "$work/stress.log"
    exit 1
}
# imaptest reports each response that breaks the protocol or its own view of the mailbox as an error.
if grep --ignore-case error "$work/stress.log"; then
    exit 1
fi
tail -n 5 "$work/stress.log"
echo "imaptest's scripted tests failed only where the list says, and ten clients found no error in 20 seconds"
