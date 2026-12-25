# Builds

The image build of [bootc-sealed-VM](https://github.com/varuniyer/bootc-sealed-VM) runs `go run ./check` as root on a throwaway Fedora instance, with the newest stable Go, and publishes the image only when it passes. The command runs the unit tests and other checks, fuzzes each fuzz target for 60 seconds, runs the [client tests](tests.md) with their Python checks, and builds for arm64 and amd64.

go.mod's `go` line is the oldest Go release that the modules' own requirements allow, and `go mod tidy` raises it when a newer module needs a newer release. The [README's quickstart](../README.md) holds the command that builds the binary.

[`check/`](../check/main.go) holds the commands of each check and of the module update that precedes them. [Tests](tests.md) covers the client tests.
