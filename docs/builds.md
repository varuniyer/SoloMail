# Builds

The image build of [bootc-sealed-vm](https://github.com/varuniyer/bootc-sealed-vm) runs `check.sh` as root on a throwaway Fedora instance, with the newest stable Go, and publishes the image only when it passes. The script runs the unit tests and other checks, the [client tests](tests.md) with their Python checks, the comparison of the system call lists, and builds for arm64 and amd64. It takes a checkout of [confined](https://github.com/varuniyer/confined) as its argument.

go.mod's `go` line is the oldest Go release that the modules' own requirements allow, and `go mod tidy` raises it when a newer module needs a newer release. The [README's quickstart](../README.md) holds the command that builds the binary.

[`check.sh`](../check.sh) holds the commands of each check and of the module update that precedes them. [Tests](tests.md) covers the client tests.

`system-calls/arm64` and `system-calls/amd64` list the system calls that solomail's code reaches on each architecture under any arguments, except `ioctl`, which the lists give by request, as the `go-system-calls` command of [confined](https://github.com/varuniyer/confined) prints them.

`system-calls/server-arm64` and `system-calls/server-amd64` list the system calls of the runs that serve mail. Those runs skip `readSecret` and `dnsCommand`, which `solomail hash` and `solomail dns` alone call, so `go-system-calls` skips the calls of both functions under `-never-called` (see confined's [generator](https://github.com/varuniyer/confined/blob/main/docs/generator.md)). A server list covers such a run from its first instruction, so it is the list from which a deployment under confined derives the server's `allowed_system_calls` entry, which the init applies before it starts solomail. The server lists leave out `ioctl`, whose two requests in the other lists are the terminal requests of `readSecret`.

A module update or a new Go release can make solomail reach a new system call, so write all four lists again after either, and `git diff` shows which calls arrived. With a checkout of confined beside solomail's and the newest stable Go release, these commands write the lists:

```
(cd ../confined/generator && go install ./go-system-calls)
for architecture in arm64 amd64; do
    CGO_ENABLED=0 GOARCH=$architecture "$(go env GOPATH)/bin/go-system-calls" . > system-calls/$architecture
    CGO_ENABLED=0 GOARCH=$architecture "$(go env GOPATH)/bin/go-system-calls" -never-called readSecret,dnsCommand . > system-calls/server-$architecture
done
```
