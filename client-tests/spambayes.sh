#!/bin/bash
# Fetches SpamBayes's source at the commit below into a temporary directory and runs TestSpamBayes,
# which compares the spam filter's score with SpamBayes's own code under Python 3.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# git checks each fetched object against the commit's hash.
git init --quiet "$work/spambayes"
git -C "$work/spambayes" fetch --quiet --depth 1 https://github.com/smontanaro/spambayes.git 8ae169fde78371780019db5b7b7acfb4950bab8f
git -C "$work/spambayes" checkout --quiet FETCH_HEAD
go test -run '^TestSpamBayes$' -v -spambayes "$work/spambayes/spambayes" .
