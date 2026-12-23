#!/bin/bash
# Runs the solomail binary that the first argument names against Pebble, Let's Encrypt's ACME test
# server, and its challenge test server. It builds both from Pebble's newest release, and the test
# TestPebble then runs with them in namespaces of its own, whose resolver the test replaces.
set -euo pipefail
solomail=$(realpath "$1")
repository=$(realpath "$(dirname "$0")/..")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tags=$(git ls-remote --tags --refs --sort=-version:refname https://github.com/letsencrypt/pebble.git 'v*')
release=$(head -n 1 <<< "$tags" | cut -d / -f 3)
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$release" https://github.com/letsencrypt/pebble.git "$work/pebble"
mkdir "$work/files"
CGO_ENABLED=0 go build -C "$work/pebble" -o "$work/files/" ./cmd/pebble ./cmd/pebble-challtestsrv
CGO_ENABLED=0 go test -C "$repository" -c -o "$work/files/solomail-test" .
# Pebble's listener serves the certificate of its test tree, which that tree's authority issued.
cp "$work/pebble/test/certs/localhost/cert.pem" "$work/files/pebble-certificate.pem"
cp "$work/pebble/test/certs/localhost/key.pem" "$work/files/pebble-key.pem"
cp "$work/pebble/test/certs/pebble.minica.pem" "$work/files/pebble-authority.pem"
cp "$solomail" "$work/files/solomail"
# "solomail hash" reads the password from a terminal alone, so script runs it on a pseudo-terminal.
script --quiet --return --command "'$solomail' hash > '$work/files/password-hash'" /dev/null <<< 'a-password-of-the-test' > /dev/null
openssl genpkey -algorithm ed25519 -out "$work/files/dkim-key.pem"
cp /etc/resolv.conf "$work/resolv.conf"
# The test replaces the resolver and serves port 53, so it runs in network and mount namespaces of its own, as the
# root of a user namespace.
SOLOMAIL_PEBBLE=$work/files unshare --user --map-root-user --net --mount bash -euo pipefail -c 'ip link set lo up; mount --bind "$1" /etc/resolv.conf
    exec "$2/solomail-test" -test.run "^TestPebble\$" -test.timeout 10m -test.v' bash "$work/resolv.conf" "$work/files" | tee "$work/test.log"
grep -q -- '^--- PASS: TestPebble ' "$work/test.log"
echo "solomail obtained, served, and renewed its certificates with Pebble $release"
