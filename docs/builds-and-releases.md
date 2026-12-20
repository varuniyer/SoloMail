# Builds and releases

Each run of the GitHub workflow takes the newest version of every module before it tests or builds, and the workflow runs on each push to `main`. A request to GitHub's API also starts a run. Go's checksum database checks each module it downloads. Each run takes the newest stable Go release, whose name it reads from go.dev and sets as `GOTOOLCHAIN`, so a run fails when solomail's code or its system call lists fail under a new release. go.mod's `go` line, the one Go version that go.mod holds, is the oldest release whose go command builds solomail. The same build on your machine takes three commands:

```
go get -u -t ./...
go mod tidy
CGO_ENABLED=0 go build -trimpath -buildvcs=false
```

A release holds a static binary for Linux on arm64 and on amd64, the go.mod and go.sum that its build resolved, and a build provenance attestation for all four files. The run writes the Go release that built the binaries into that go.mod's `toolchain` line. A checkout of the release's tag with those two files in place of its own builds the same binaries under the build command above, with `GOOS=linux`, `GOARCH` set to the architecture, and `GOTOOLCHAIN` set to that release.

`system-calls/arm64` and `system-calls/amd64` list the system calls that solomail's code reaches on each architecture, as the `go-operations` command of [confined](https://github.com/varuniyer/confined) prints them. The workflow prints both lists again after it updates the modules and fails with the difference when one has changed. A module update or a new Go release that makes solomail reach a new system call therefore waits for a commit that changes the list, and its diff shows which calls arrived. The run's error names the Go release that it ran. With a checkout of confined beside solomail's and the newest stable Go release, these commands write the lists:

```
(cd ../confined/generator && go install ./go-operations)
for architecture in arm64 amd64; do
    CGO_ENABLED=0 GOARCH=$architecture "$(go env GOPATH)/bin/go-operations" . > system-calls/$architecture
done
```
