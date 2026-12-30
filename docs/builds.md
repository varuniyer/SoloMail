# Builds

The image build of [sealed-Go-Linux](https://github.com/varuniyer/sealed-Go-Linux) runs `go run ./check` as root on a throwaway Fedora instance, with the newest stable Go, and publishes the image only when it passes. The command runs the unit tests and other checks, fuzzes each fuzz target for 60 seconds, runs the `pebble`, `every-request`, and `wkd` [client tests](tests.md), and builds for arm64 and amd64.

go.mod's `go` line is the oldest Go release that the modules' own requirements allow, and `go mod tidy` raises it when a newer module needs a newer release. The [README's quickstart](../README.md) holds the command that builds the binary. go.mod replaces the DNS-01-certificates and PBKDF2-passwords modules with the directories `../DNS-01-certificates` and `../PBKDF2-passwords`, so a build needs both repositories' checkouts beside this one.

[`check/`](../check/main.go) holds the commands of each check and of the module update that precedes them. The check command imports my Go-CI-checks package, which go.mod replaces with the directory `../Go-CI-checks`, so a run of the check needs that repository's checkout beside this one. [Tests](tests.md) covers the client tests.
