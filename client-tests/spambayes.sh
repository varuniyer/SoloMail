#!/bin/bash
# Fetches SpamBayes's source into a temporary directory and runs TestSpamBayes, which compares the
# spam filter's score with SpamBayes's own code under Python 3.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
client-tests/fetch-spambayes.sh "$work/spambayes"
go test -run '^TestSpamBayes$' -v -spambayes "$work/spambayes/spambayes" .
