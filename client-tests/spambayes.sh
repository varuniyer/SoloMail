#!/bin/bash
# Fetches SpamBayes's source and Python 3.13.16 into a temporary directory, installs the newest
# pydantic beside them, and runs TestSpamBayes, which compares the spam filter's score with
# SpamBayes's own code. It then requires client-tests/spambayes.py to refuse three inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
client-tests/fetch-spambayes.sh "$work/spambayes"
client-tests/fetch-python.sh "$work/python"
"$work/python/bin/python3" -m venv "$work/environment"
"$work/environment/bin/pip" install --quiet --disable-pip-version-check pydantic
PATH="$work/environment/bin:$PATH" go test -run '^TestSpamBayes$' -v -spambayes "$work/spambayes/spambayes" .
# Each line holds pydantic's name for a refusal and an input that the script must refuse with it:
# a key outside of the inputs, a string in a number's place, and a number that is not finite.
while read -r refusal input; do
  if "$work/environment/bin/python3" -I client-tests/spambayes.py "$work/spambayes/spambayes" <<< "$input" > /dev/null 2> "$work/refusal" || ! grep --quiet --fixed-strings "type=$refusal," "$work/refusal"; then
    cat "$work/refusal" >&2
    echo "client-tests/spambayes.py must refuse $input with $refusal." >&2
    exit 1
  fi
done << 'INPUTS'
extra_forbidden {"tails": [], "counts": [], "tables": [], "more": []}
float_type {"tails": [["0.5", 2]], "counts": [], "tables": []}
finite_number {"tails": [[NaN, 2]], "counts": [], "tables": []}
INPUTS
