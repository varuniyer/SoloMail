package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
)

func download(url string, writer io.Writer) error {
	response, err := http.Get(url)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 {
		return errors.New(url + ": " + response.Status)
	}
	_, err = io.Copy(writer, response.Body)
	return err
}

// fetchPython unpacks CPython 3.13.16 for this machine's architecture into directory, from python-build-standalone's
// release 20261020, and leaves its interpreter at bin/python3.
func fetchPython(directory string) error {
	// Each SHA-256 is that of the release's archive for one architecture.
	archives := map[string]struct{ machine, sha256 string }{
		"arm64": {"aarch64", "83621f7b2b1e5da63cae0b4c67612974547b14262676608e830e246cb832d07d"},
		"amd64": {"x86_64", "f326b7a386bf22def82e55dc3b95d2bef8b7c938b4c98ec32dd65433e7720b50"},
	}
	archive, ok := archives[runtime.GOARCH]
	if !ok {
		return errors.New("client-tests has the SHA-256 of the archives for arm64 and amd64 alone, and this machine is " + runtime.GOARCH)
	}
	if err := os.Mkdir(directory, 0o755); err != nil {
		return err
	}
	name := directory + "/python.tar.gz"
	file, err := os.Create(name)
	if err != nil {
		return err
	}
	defer file.Close()
	digest := sha256.New()
	err = download("https://github.com/astral-sh/python-build-standalone/releases/download/20261020/cpython-3.13.16+20261020-"+
		archive.machine+"-unknown-linux-gnu-install_only_stripped.tar.gz", io.MultiWriter(file, digest))
	if err != nil {
		return err
	}
	if sum := hex.EncodeToString(digest.Sum(nil)); sum != archive.sha256 {
		return fmt.Errorf("%s has the SHA-256 %s", name, sum)
	}
	if err := run(nil, "tar", "--extract", "--gzip", "--file", name, "--directory", directory, "--strip-components", "1"); err != nil {
		return err
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	version, err := exec.Command(directory+"/bin/python3", "--version").Output()
	if err == nil && string(version) != "Python 3.13.16\n" {
		err = fmt.Errorf("the archive holds %q", version)
	}
	return err
}

func fetchSpamBayes(directory string) error {
	// git checks each fetched object against the commit's hash.
	for _, arguments := range [][]string{
		{"init", "--quiet", directory},
		{"-C", directory, "fetch", "--quiet", "--depth", "1", "https://github.com/smontanaro/spambayes.git", "8ae169fde78371780019db5b7b7acfb4950bab8f"},
		{"-C", directory, "checkout", "--quiet", "FETCH_HEAD"},
	} {
		if err := run(nil, "git", arguments...); err != nil {
			return err
		}
	}
	return nil
}
