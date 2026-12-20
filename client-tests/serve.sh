# A client test sources this file after it sets $imaild to the binary's path. $work is the test's
# directory, which holds a certificate for localhost and 127.0.0.1 in certificate.pem, its key in
# key.pem, and a DKIM key in dkim-key.pem.
work=$(mktemp -d)
servers=()
trap 'kill "${servers[@]}"; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -keyout "$work/key.pem" -out "$work/certificate.pem" 2> /dev/null
openssl genpkey -algorithm ed25519 -out "$work/dkim-key.pem"

# serve starts an imaild for the user that its first argument names, whose password the file
# $work/<user>-password holds, with the flags that follow.
serve() {
    "$imaild" hash < "$work/$1-password" > "$work/$1-password-hash"
    "$imaild" -user "$1" -password-hash "$work/$1-password-hash" -dkim-selector selector -dkim-key "$work/dkim-key.pem" -certificate "$work/certificate.pem" -key "$work/key.pem" "${@:2}" &
    servers+=($!)
}

# await returns once each loopback port of its arguments takes a connection.
await() {
    until (for awaited; do exec 3<> "/dev/tcp/127.0.0.1/$awaited"; done) 2> /dev/null; do
        sleep 0.1
    done
}
