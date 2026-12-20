#!/bin/bash
# Fetches SpamBayes's source at the commit below into the directory that the first argument names.
set -euo pipefail
# git checks each fetched object against the commit's hash.
git init --quiet "$1"
git -C "$1" fetch --quiet --depth 1 https://github.com/smontanaro/spambayes.git 8ae169fde78371780019db5b7b7acfb4950bab8f
git -C "$1" checkout --quiet FETCH_HEAD
