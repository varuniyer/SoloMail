#!/bin/bash
# Fetches SpamBayes's source and Python 3.13.16 into a temporary directory and runs TestSpamBayes,
# which compares the spam filter's score with SpamBayes's own code under that Python.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
client-tests/fetch-spambayes.sh "$work/spambayes"
client-tests/fetch-python.sh "$work/python"
PATH="$work/python/bin:$PATH" go test -run '^TestSpamBayes$' -v -spambayes "$work/spambayes/spambayes" .
