#!/bin/bash
# Unpacks CPython 3.13.16 for this machine's architecture into the directory that the first argument
# names, from python-build-standalone's release 20261020, and leaves its interpreter at bin/python3.
set -euo pipefail
# Each SHA-256 is that of the release's archive for one architecture.
case $(uname -m) in
  aarch64) sha256=83621f7b2b1e5da63cae0b4c67612974547b14262676608e830e246cb832d07d ;;
  x86_64) sha256=f326b7a386bf22def82e55dc3b95d2bef8b7c938b4c98ec32dd65433e7720b50 ;;
  *) echo "This script has the SHA-256 of the archives for aarch64 and x86_64 alone, and this machine is $(uname -m)." >&2; exit 1 ;;
esac
mkdir "$1"
curl --fail --silent --show-error --location --output "$1/python.tar.gz" "https://github.com/astral-sh/python-build-standalone/releases/download/20261020/cpython-3.13.16+20261020-$(uname -m)-unknown-linux-gnu-install_only_stripped.tar.gz"
sha256sum --check --quiet <<< "$sha256  $1/python.tar.gz"
tar --extract --gzip --file "$1/python.tar.gz" --directory "$1" --strip-components 1
rm "$1/python.tar.gz"
test "$("$1/bin/python3" --version)" = 'Python 3.13.16'
