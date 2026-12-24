#!/usr/bin/env bash
# Runs every check of this repository, as root on a throwaway Fedora instance with the newest stable Go on PATH.
# The checks run as nobody on a copy of the checkout.
set -euo pipefail
# The lock makes the checks of the other repositories on this instance wait, because one dnf runs at a time.
flock /var/tmp/check-dnf.lock dnf -y -q install git diffutils findutils util-linux util-linux-script iproute openssl openssl-devel zlib-ng-compat-devel python3 swaks perl-Net-SSLeay isync gcc make automake autoconf libtool pkgconf-pkg-config gettext-devel bison flex wget2-wget
work=$(mktemp -d /var/tmp/c.XXXXXX)
trap 'rm -rf "$work"' EXIT
cp -a "$(dirname "$(realpath "$0")")" "$work/repository"
mkdir "$work/home" "$work/tmp"
chown -R nobody:nobody "$work"
chmod 755 "$work"
# /tmp is memory on Fedora, so builds and tests write under $work.
export work CGO_ENABLED=0 GOFLAGS='-trimpath -buildvcs=false' architectures='arm64 amd64'

# in_parallel runs each command in the background, prints each log whole, and fails if any command failed. A
# background job starts with SIGINT and SIGQUIT ignored, which the tests of signals must not inherit.
in_parallel() {
    local command pid status=0 index=0 pids=() logs=()
    for command in "$@"; do
        logs+=("$(mktemp "$work/tmp/log.XXXXXX")")
        (trap - INT QUIT; $command) > "${logs[-1]}" 2>&1 &
        pids+=($!)
    done
    for command in "$@"; do
        pid=${pids[index]}
        if wait "$pid"; then echo "=== The check $command passed."; else echo "=== The check $command failed."; status=1; fi
        cat "${logs[index]}"
        index=$((index + 1))
    done
    return "$status"
}

static_checks() {
    unformatted=$("$(go env GOROOT)/bin/gofmt" -l .)
    [ -z "$unformatted" ] || { echo "gofmt would change these files: $unformatted"; exit 1; }
    go vet ./...
    packages=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' .)
    [ "$packages" = SoloMail ] || { echo "packages from outside the standard library: $packages"; exit 1; }
    go run golang.org/x/vuln/cmd/govulncheck@latest ./...
}

# The mbsync and imaptest tests listen on the same ports.
imap_port_tests() {
    go run ./client-tests mbsync "$work/solomail"
    go run ./client-tests imaptest "$work/solomail"
}

python_checks() {
    go run ./client-tests spambayes | tee "$work/spambayes.log"
    grep -q -- '^--- PASS: TestSpamBayes ' "$work/spambayes.log"
    go run ./client-tests fetch-python "$work/python"
    "$work/python/bin/python3" -m venv "$work/python-checks"
    "$work/python-checks/bin/pip" install --quiet ruff basedpyright pydantic
    "$work/python-checks/bin/ruff" format --no-cache --check client-tests
    go run ./client-tests fetch-spambayes "$work/spambayes"
    PYTHONPATH="$work/spambayes/spambayes" "$work/python-checks/bin/basedpyright" --warnings --pythonpath "$work/python-checks/bin/python" --project client-tests
}

cross_builds() {
    for architecture in $architectures; do
        GOARCH=$architecture go build -o "$work/solomail-linux-$architecture" .
    done
}

unprivileged_checks() {
    cd "$work/repository"
    go get -u -t ./...
    go mod tidy
    go build -o "$work/solomail" .
    in_parallel static_checks 'go test ./...' "go run ./client-tests swaks $work/solomail" imap_port_tests "go run ./client-tests pebble $work/solomail" python_checks cross_builds
}
export -f unprivileged_checks in_parallel static_checks imap_port_tests python_checks cross_builds
setpriv --reuid=nobody --regid=nobody --clear-groups --no-new-privs env -u GOPATH -u GOCACHE -u GOMODCACHE -u XDG_CACHE_HOME HOME="$work/home" TMPDIR="$work/tmp" SHELL=/bin/bash bash -euo pipefail -c unprivileged_checks
