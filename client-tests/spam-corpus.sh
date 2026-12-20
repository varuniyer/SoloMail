#!/bin/bash
# Fetches the SpamAssassin public corpus and the first set of Enron-Spam into a temporary directory
# and runs TestSpamCorpus on each, which logs the spam filter's verdicts under cross-validation.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/spamassassin" "$work/enron" "$work/enron-archive"
for archive in 20030228_easy_ham 20030228_easy_ham_2 20030228_hard_ham 20030228_spam 20050311_spam_2; do
    curl --fail --silent --show-error "https://spamassassin.apache.org/old/publiccorpus/$archive.tar.bz2" | tar --extract --bzip2 --no-same-owner --directory "$work/spamassassin"
done
# Each archive holds a file of shell commands beside its messages.
rm "$work"/spamassassin/*/cmds
curl --fail --silent --show-error https://www2.aueb.gr/users/ion/data/enron-spam/preprocessed/enron1.tar.gz | tar --extract --gzip --no-same-owner --directory "$work/enron-archive"
mv "$work/enron-archive/enron1/ham" "$work/enron-archive/enron1/spam" "$work/enron"
# An Enron-Spam file is a Subject line and a body, so an empty line after the first line makes it a message.
sed --in-place 1G "$work"/enron/*/*
for corpus in spamassassin enron; do
    go test -run '^TestSpamCorpus$' -v -spam-corpus "$work/$corpus" .
done
