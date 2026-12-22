package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A fakeACME answers an ACME client as RFC 8555 says, for the tests. It verifies each JWS under
// the account key with the standard library and keeps each certificate request. validate decides
// a challenge from the name, the type, and the key authorization, and nil accepts each one.
type fakeACME struct {
	stateMutex   sync.Mutex
	url          string
	authority    *x509.Certificate
	authorityKey *ecdsa.PrivateKey
	now          func() time.Time
	lifetime     time.Duration
	validate     func(name, challengeType, keyAuthorization string) error
	refusing     bool
	nonces       map[string]bool
	refusedNonce bool
	accountKey   *ecdsa.PublicKey
	thumbprint   string
	orders       []*fakeOrder
	requests     []*x509.CertificateRequest
}

// A fakeOrder is one order of the fakeACME with the status of its one authorization for each name.
type fakeOrder struct {
	names    []string
	statuses []string
	chain    []byte
}

// startACME serves a fakeACME on a loopback port over TLS and returns it with a pool that trusts
// its listener's certificate.
func startACME(t *testing.T) (*fakeACME, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := x509.ParseCertificate(encoded)
	fake := &fakeACME{authority: authority, authorityKey: key, now: time.Now, lifetime: 90 * 24 * time.Hour, nonces: map[string]bool{}}
	testServer := httptest.NewTLSServer(fake)
	t.Cleanup(testServer.Close)
	fake.url = testServer.URL
	roots := x509.NewCertPool()
	roots.AddCert(testServer.Certificate())
	return fake, roots
}

func (fake *fakeACME) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	fake.stateMutex.Lock()
	defer fake.stateMutex.Unlock()
	nonce := fmt.Sprintf("nonce-%d", len(fake.nonces))
	fake.nonces[nonce] = true
	writer.Header().Set("Replay-Nonce", nonce)
	answer := func(status int, value any) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		json.NewEncoder(writer).Encode(value)
	}
	problem := func(status int, problemType, detail string) {
		answer(status, map[string]string{"type": "urn:ietf:params:acme:error:" + problemType, "detail": detail})
	}
	segments := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	switch {
	case request.Method == http.MethodGet && segments[0] == "directory":
		answer(http.StatusOK, map[string]string{"newNonce": fake.url + "/new-nonce", "newAccount": fake.url + "/new-account", "newOrder": fake.url + "/new-order"})
		return
	case request.Method == http.MethodHead && segments[0] == "new-nonce":
		return
	case request.Method != http.MethodPost || fake.refusing:
		problem(http.StatusServiceUnavailable, "serverInternal", "The test made the server refuse the request.")
		return
	}

	var jws struct{ Protected, Payload, Signature string }
	var protected struct {
		Alg, Nonce, URL, Kid string
		JWK                  struct{ Crv, Kty, X, Y string }
	}
	body, _ := io.ReadAll(request.Body)
	if json.Unmarshal(body, &jws) != nil {
		problem(http.StatusBadRequest, "malformed", "The body is no JWS.")
		return
	}
	encodedProtected, _ := base64URL.DecodeString(jws.Protected)
	payload, _ := base64URL.DecodeString(jws.Payload)
	signature, _ := base64URL.DecodeString(jws.Signature)
	json.Unmarshal(encodedProtected, &protected)
	// The first nonce that a client sends is refused once, as an ACME server may refuse each one.
	if !fake.nonces[protected.Nonce] || !fake.refusedNonce {
		fake.refusedNonce = true
		problem(http.StatusBadRequest, "badNonce", "The nonce is not one that the server holds.")
		return
	}
	delete(fake.nonces, protected.Nonce)
	key := fake.accountKey
	if segments[0] == "new-account" {
		x, _ := base64URL.DecodeString(protected.JWK.X)
		y, _ := base64URL.DecodeString(protected.JWK.Y)
		parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil || protected.JWK.Crv != "P-256" || protected.JWK.Kty != "EC" || protected.Kid != "" {
			problem(http.StatusBadRequest, "malformed", "The JWS must name a P-256 key and no account.")
			return
		}
		key = parsed
	} else if protected.Kid != fake.url+"/account/1" {
		problem(http.StatusBadRequest, "accountDoesNotExist", "The JWS must name the account's URL.")
		return
	}
	digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if protected.Alg != "ES256" || protected.URL != fake.url+request.URL.Path || len(signature) != 64 || key == nil ||
		!ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		problem(http.StatusBadRequest, "malformed", "The JWS must carry an ES256 signature of the account key over its own URL.")
		return
	}

	number := 0
	if len(segments) > 1 {
		fmt.Sscan(segments[1], &number)
	}
	orderJSON := func(order *fakeOrder) map[string]any {
		status, authorizations := "ready", []string{}
		for index, authorizationStatus := range order.statuses {
			authorizations = append(authorizations, fmt.Sprintf("%s/authorization/%d/%d", fake.url, number, index))
			if authorizationStatus != "valid" {
				status = "pending"
			}
		}
		if order.chain != nil {
			status = "valid"
		}
		return map[string]any{"status": status, "authorizations": authorizations, "finalize": fmt.Sprintf("%s/finalize/%d", fake.url, number),
			"certificate": fmt.Sprintf("%s/certificate/%d", fake.url, number)}
	}
	switch segments[0] {
	case "new-account":
		var account struct{ TermsOfServiceAgreed bool }
		if json.Unmarshal(payload, &account) != nil || !account.TermsOfServiceAgreed {
			problem(http.StatusBadRequest, "userActionRequired", "The account must agree to the terms of service.")
			return
		}
		fake.accountKey = key
		thumbprint := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, protected.JWK.X, protected.JWK.Y))
		fake.thumbprint = base64URL.EncodeToString(thumbprint[:])
		writer.Header().Set("Location", fake.url+"/account/1")
		answer(http.StatusCreated, map[string]string{"status": "valid"})
	case "new-order":
		var wanted struct {
			Identifiers []struct{ Type, Value string }
		}
		json.Unmarshal(payload, &wanted)
		order := &fakeOrder{}
		for _, identifier := range wanted.Identifiers {
			order.names, order.statuses = append(order.names, identifier.Value), append(order.statuses, "pending")
		}
		fake.orders = append(fake.orders, order)
		number = len(fake.orders) - 1
		writer.Header().Set("Location", fmt.Sprintf("%s/order/%d", fake.url, number))
		answer(http.StatusCreated, orderJSON(order))
	case "order":
		answer(http.StatusOK, orderJSON(fake.orders[number]))
	case "authorization", "challenge":
		order := fake.orders[number]
		index := 0
		fmt.Sscan(segments[2], &index)
		if segments[0] == "challenge" {
			order.statuses[index] = "valid"
			if fake.validate != nil {
				if err := fake.validate(order.names[index], segments[3], fmt.Sprintf("token-%d-%d.%s", number, index, fake.thumbprint)); err != nil {
					order.statuses[index] = "invalid"
				}
			}
		}
		challenges := []map[string]string{}
		for _, challengeType := range []string{"http-01", "dns-01", "tls-alpn-01"} {
			challenges = append(challenges, map[string]string{"type": challengeType, "token": fmt.Sprintf("token-%d-%d", number, index),
				"url": fmt.Sprintf("%s/challenge/%d/%d/%s", fake.url, number, index, challengeType)})
		}
		answer(http.StatusOK, map[string]any{"status": order.statuses[index], "identifier": map[string]string{"type": "dns", "value": order.names[index]}, "challenges": challenges})
	case "finalize":
		order := fake.orders[number]
		var finalized struct{ CSR string }
		json.Unmarshal(payload, &finalized)
		encoded, _ := base64URL.DecodeString(finalized.CSR)
		certificateRequest, err := x509.ParseCertificateRequest(encoded)
		if err != nil || certificateRequest.CheckSignature() != nil || orderJSON(order)["status"] != "ready" {
			problem(http.StatusForbidden, "orderNotReady", "The order must be ready, and its request must carry its key's signature.")
			return
		}
		fake.requests = append(fake.requests, certificateRequest)
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(number) + 2), DNSNames: certificateRequest.DNSNames, NotBefore: fake.now(), NotAfter: fake.now().Add(fake.lifetime)}
		leaf, err := x509.CreateCertificate(rand.Reader, template, fake.authority, certificateRequest.PublicKey, fake.authorityKey)
		if err != nil {
			problem(http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		order.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fake.authority.Raw})...)
		answer(http.StatusOK, orderJSON(order))
	case "certificate":
		writer.Header().Set("Content-Type", "application/pem-certificate-chain")
		writer.Write(fake.orders[number].chain)
	default:
		problem(http.StatusNotFound, "malformed", "The server has no such resource.")
	}
}
