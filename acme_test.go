package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// newACMEClient returns a client of the directory under a new account key.
func newACMEClient(t *testing.T, directory string, roots *x509.CertPool) *acmeClient {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &acmeClient{directory: directory, key: key, client: httpsClient(roots)}
}

func TestACMEObtainsACertificateUnderSignedRequests(t *testing.T) {
	fake, roots := startACME(t)
	client := newACMEClient(t, fake.url+"/directory", roots)
	certificateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// golang.org/x/crypto's ACME client computes the thumbprint that the key authorizations must hold.
	thumbprint, err := acme.JWKThumbprint(client.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	var presented, removed []string
	present := func(_ context.Context, name string, keyAuthorizations map[string]string) (string, func(), error) {
		token, _, _ := strings.Cut(keyAuthorizations["dns-01"], ".")
		if len(keyAuthorizations) != 3 || keyAuthorizations["dns-01"] != token+"."+thumbprint || keyAuthorizations["tls-alpn-01"] != keyAuthorizations["dns-01"] {
			t.Errorf("the key authorizations of %s = %v", name, keyAuthorizations)
		}
		presented = append(presented, name)
		return "dns-01", func() { removed = append(removed, name) }, nil
	}
	names := []string{"mail.example.org", "mta-sts.example.org"}
	fake.validate = func(name, challengeType, keyAuthorization string) error {
		if challengeType != "dns-01" || !strings.HasSuffix(keyAuthorization, "."+thumbprint) || slices.Contains(removed, name) {
			t.Errorf("the server validates %s of %s with %s after the removals %v", challengeType, name, keyAuthorization, removed)
		}
		return nil
	}
	chain, err := client.obtain(context.Background(), names, certificateKey, present)
	if err != nil {
		t.Fatal(err)
	}
	// The fake verified each JWS and the certificate request with the standard library before it issued.
	block, rest := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !slices.Equal(leaf.DNSNames, names) || !certificateKey.PublicKey.Equal(leaf.PublicKey) || len(rest) == 0 {
		t.Errorf("the chain's first certificate = %+v, %v", leaf, err)
	}
	if len(fake.requests) != 1 || !slices.Equal(fake.requests[0].DNSNames, names) || !certificateKey.PublicKey.Equal(fake.requests[0].PublicKey) {
		t.Errorf("certificate requests = %+v", fake.requests)
	}
	if !slices.Equal(presented, names) || !slices.Equal(removed, []string{"mta-sts.example.org", "mail.example.org"}) || !fake.refusedNonce {
		t.Errorf("presented = %v, removed = %v, and the fake refused a nonce: %v", presented, removed, fake.refusedNonce)
	}

	// A challenge that the server finds invalid ends the order, and its response is removed.
	presented, removed = nil, nil
	fake.validate = func(string, string, string) error { return errors.New("the test refuses the challenge") }
	if _, err := client.obtain(context.Background(), names[:1], certificateKey, present); err == nil || !strings.Contains(err.Error(), `"invalid"`) {
		t.Errorf("obtain with an invalid challenge: %v", err)
	}
	if !slices.Equal(removed, names[:1]) || len(fake.requests) != 1 {
		t.Errorf("removed = %v, certificate requests = %d", removed, len(fake.requests))
	}
}

func TestACMERefusesHostileAnswers(t *testing.T) {
	fake, _ := startACME(t)
	// The cleanups run in the reverse of their order, so the handler that waits ends before its server closes.
	release := make(chan struct{})
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		message string
	}{
		{"a directory above responseBytes", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Write([]byte(`{"newNonce": "` + strings.Repeat("a", responseBytes) + `"}`))
		}, "more than"},
		{"a directory of malformed JSON", func(writer http.ResponseWriter, _ *http.Request) { writer.Write([]byte(`{"newNonce": [`)) }, "JSON"},
		{"a directory that redirects to another server", func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, fake.url+"/directory", http.StatusFound)
		}, "302"},
		{"a directory that names a URL over plain HTTP", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Write([]byte(`{"newNonce": "http://127.0.0.1:1/new-nonce", "newAccount": "http://127.0.0.1:1/new-account", "newOrder": "http://127.0.0.1:1/new-order"}`))
		}, "https://"},
		{"a directory that never answers", func(http.ResponseWriter, *http.Request) { <-release }, "Timeout"},
	} {
		testServer := httptest.NewTLSServer(test.handler)
		t.Cleanup(testServer.Close)
		roots := x509.NewCertPool()
		roots.AddCert(testServer.Certificate())
		client := newACMEClient(t, testServer.URL, roots)
		client.client.Timeout = 200 * time.Millisecond
		present := func(context.Context, string, map[string]string) (string, func(), error) {
			t.Errorf("%s led to a challenge", test.name)
			return "", nil, errors.New("the test presents no challenge")
		}
		if _, err := client.obtain(context.Background(), []string{"mail.example.org"}, client.key, present); err == nil || !strings.Contains(err.Error(), test.message) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	t.Cleanup(func() { close(release) })
	plain := newACMEClient(t, "http://127.0.0.1:1/directory", nil)
	if _, err := plain.obtain(context.Background(), []string{"mail.example.org"}, plain.key, nil); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("a directory over plain HTTP: %v", err)
	}
}
