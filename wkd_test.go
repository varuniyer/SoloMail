package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpenPGPPublicKeyRefusesOtherFiles(t *testing.T) {
	// The first bytes are those of a Public-Key packet in the legacy format with a two-byte length and in the current format.
	for _, key := range []string{"\x99\x01\x0d", "\xc6\x33"} {
		if _, err := openPGPPublicKey([]byte(key)); err != nil {
			t.Errorf("%q: %v", key, err)
		}
	}
	// An armored key, and the Secret-Key packet of each format.
	for _, refused := range []string{"", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "\x95\x01\x0d", "\xc5\x33"} {
		if _, err := openPGPPublicKey([]byte(refused)); err == nil {
			t.Errorf("openPGPPublicKey took %q", refused)
		}
	}
}

func TestWKDHandlersServeTheKeyAndPolicy(t *testing.T) {
	router := http.NewServeMux()
	addWKDHandlers(router, []byte("\xc6key"))
	testServer := httptest.NewServer(router)
	defer testServer.Close()
	for _, test := range []struct {
		path, contentType, body string
		status                  int
	}{
		{"/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe", "application/octet-stream", "\xc6key", http.StatusOK},
		{"/.well-known/openpgpkey/example.org/policy", "text/plain", "", http.StatusOK},
		{"/.well-known/openpgpkey/example.org/hu/", "text/plain; charset=utf-8", "404 page not found\n", http.StatusNotFound},
		{"/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q", "text/plain; charset=utf-8", "404 page not found\n", http.StatusNotFound},
	} {
		response, err := http.Get(testServer.URL + test.path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != test.status || response.Header.Get("Content-Type") != test.contentType || string(body) != test.body {
			t.Errorf("%s = %d, %q, %q", test.path, response.StatusCode, response.Header.Get("Content-Type"), body)
		}
	}
}
