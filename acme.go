package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// An acmeClient orders certificates from an ACME server (RFC 8555) under one account key on the
// curve P-256. directory is the URL of the server's directory, and the client reads the other
// members from the server: the directory's URLs, the account's URL, and the nonce of the next request.
type acmeClient struct {
	directory string
	key       *ecdsa.PrivateKey
	client    *http.Client
	urls      struct{ NewNonce, NewAccount, NewOrder string }
	account   string
	nonce     string
}

// An acmeOrder is the JSON of an order.
type acmeOrder struct {
	Authorizations []string
	Finalize       string
	Certificate    string
}

// An acmeAuthorization is the JSON of an order's authorization for one name.
type acmeAuthorization struct {
	Status     string
	Identifier struct{ Value string }
	Challenges []struct{ Type, URL, Token string }
}

// base64URL is the encoding of RFC 7515 section 2, which every part of a JWS takes.
var base64URL = base64.RawURLEncoding

// jwk returns the account's public key as a JSON Web Key with its members in the order of their
// names, which is the form whose SHA-256 is the key's thumbprint (RFC 7638 section 3).
func (acme *acmeClient) jwk() []byte {
	public, _ := acme.key.PublicKey.ECDH()
	point := public.Bytes()
	encoded, _ := json.Marshal(map[string]string{"crv": "P-256", "kty": "EC", "x": base64URL.EncodeToString(point[1:33]), "y": base64URL.EncodeToString(point[33:])})
	return encoded
}

// fetch sends the request and returns the body of a 2xx answer of at most responseBytes with the
// answer's header. Each URL that the server names must begin with "https://".
func (acme *acmeClient) fetch(ctx context.Context, method, url string, body []byte) ([]byte, http.Header, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, nil, fmt.Errorf("The ACME server's URLs must begin with https://, and one is %.200q.", url)
	}
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Content-Type", "application/jose+json")
	response, err := acme.client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, responseBytes+1))
	if nonce := response.Header.Get("Replay-Nonce"); nonce != "" {
		acme.nonce = nonce
	}
	switch {
	case err != nil:
		return nil, nil, err
	case len(content) > responseBytes:
		return nil, nil, fmt.Errorf("The ACME server answered %s with more than %d bytes.", url, responseBytes)
	case response.StatusCode < 200 || response.StatusCode > 299:
		return nil, nil, &acmeProblem{response.Status, content}
	}
	return content, response.Header, nil
}

// An acmeProblem is an answer outside 2xx with its body, which is a problem document (RFC 7807)
// where the ACME server refuses a request.
type acmeProblem struct {
	status string
	body   []byte
}

func (problem *acmeProblem) Error() string {
	return fmt.Sprintf("The ACME server answered %s: %.500s", problem.status, problem.body)
}

// post sends the payload's JSON to the URL as a JWS under the account key (RFC 8555 section 6.2),
// and an empty payload for nil, which is a POST-as-GET. It sends the request again under the
// answer's nonce where the server refuses the nonce.
func (acme *acmeClient) post(ctx context.Context, url string, payload any) ([]byte, http.Header, error) {
	var marshaledPayload []byte
	if payload != nil {
		var err error
		if marshaledPayload, err = json.Marshal(payload); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		if acme.nonce == "" {
			if _, _, err := acme.fetch(ctx, http.MethodHead, acme.urls.NewNonce, nil); err != nil {
				return nil, nil, err
			}
		}
		protected := map[string]any{"alg": "ES256", "nonce": acme.nonce, "url": url, "kid": acme.account}
		// The request that creates or finds the account names the key itself.
		if acme.account == "" {
			delete(protected, "kid")
			protected["jwk"] = json.RawMessage(acme.jwk())
		}
		acme.nonce = ""
		marshaled, _ := json.Marshal(protected)
		encodedProtected, encodedPayload := base64URL.EncodeToString(marshaled), base64URL.EncodeToString(marshaledPayload)
		digest := sha256.Sum256([]byte(encodedProtected + "." + encodedPayload))
		signatureR, signatureS, err := ecdsa.Sign(rand.Reader, acme.key, digest[:])
		if err != nil {
			return nil, nil, err
		}
		// An ES256 signature is the two numbers as 32 bytes each (RFC 7518 section 3.4).
		body, _ := json.Marshal(map[string]string{"protected": encodedProtected, "payload": encodedPayload,
			"signature": base64URL.EncodeToString(append(signatureR.FillBytes(make([]byte, 32)), signatureS.FillBytes(make([]byte, 32))...))})
		content, header, err := acme.fetch(ctx, http.MethodPost, url, body)
		var problem *acmeProblem
		if attempt < 3 && errors.As(err, &problem) && bytes.Contains(problem.body, []byte("urn:ietf:params:acme:error:badNonce")) {
			continue
		}
		return content, header, err
	}
}

// poll reads the order or the authorization at the URL until its status is "valid" and returns
// its JSON. It waits between the reads as long as the answer's Retry-After header says, or two seconds.
func (acme *acmeClient) poll(ctx context.Context, url string) ([]byte, error) {
	for {
		var polled struct{ Status string }
		content, header, err := acme.post(ctx, url, nil)
		if err == nil {
			err = json.Unmarshal(content, &polled)
		}
		switch {
		case err != nil:
			return nil, err
		case polled.Status == "valid":
			return content, nil
		case polled.Status != "pending" && polled.Status != "processing" && polled.Status != "ready":
			return nil, fmt.Errorf("The ACME server gives %s the status %q: %.500s", url, polled.Status, content)
		}
		wait := 2 * time.Second
		if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds > 0 && seconds <= 60 {
			wait = time.Duration(seconds) * time.Second
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// obtain orders a certificate for the names and the key and returns its chain in PEM. For each
// name, present gets the key authorization of each challenge type that the server offers, puts the
// response of one type in place, and returns that type and a function that removes the response.
func (acme *acmeClient) obtain(ctx context.Context, names []string, key crypto.Signer,
	present func(ctx context.Context, name string, keyAuthorizations map[string]string) (string, func(), error)) ([]byte, error) {
	if acme.urls.NewOrder == "" {
		content, _, err := acme.fetch(ctx, http.MethodGet, acme.directory, nil)
		if err == nil {
			err = json.Unmarshal(content, &acme.urls)
		}
		if err != nil {
			return nil, err
		}
	}
	// The server answers with the URL of the key's account, which it creates where the key has none.
	// The request agrees to the server's terms of service, as RFC 8555 section 7.3 requires.
	if acme.account == "" {
		_, header, err := acme.post(ctx, acme.urls.NewAccount, map[string]bool{"termsOfServiceAgreed": true})
		if err != nil {
			return nil, err
		}
		acme.account = header.Get("Location")
	}
	identifiers := make([]map[string]string, len(names))
	for index, name := range names {
		identifiers[index] = map[string]string{"type": "dns", "value": name}
	}
	content, header, err := acme.post(ctx, acme.urls.NewOrder, map[string]any{"identifiers": identifiers})
	var order acmeOrder
	if err == nil {
		err = json.Unmarshal(content, &order)
	}
	if err != nil {
		return nil, err
	}
	orderURL := header.Get("Location")
	thumbprint := sha256.Sum256(acme.jwk())
	for _, url := range order.Authorizations {
		var authorization acmeAuthorization
		content, _, err := acme.post(ctx, url, nil)
		if err == nil {
			err = json.Unmarshal(content, &authorization)
		}
		if err != nil {
			return nil, err
		}
		if authorization.Status == "valid" {
			continue
		}
		// A key authorization is the challenge's token and the account key's thumbprint (RFC 8555 section 8.1).
		keyAuthorizations, challengeURLs := map[string]string{}, map[string]string{}
		for _, challenge := range authorization.Challenges {
			keyAuthorizations[challenge.Type] = challenge.Token + "." + base64URL.EncodeToString(thumbprint[:])
			challengeURLs[challenge.Type] = challenge.URL
		}
		presented, remove, err := present(ctx, authorization.Identifier.Value, keyAuthorizations)
		if err != nil {
			return nil, err
		}
		defer remove()
		if _, _, err := acme.post(ctx, challengeURLs[presented], struct{}{}); err != nil {
			return nil, err
		}
		if _, err := acme.poll(ctx, url); err != nil {
			return nil, err
		}
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		return nil, err
	}
	if _, _, err := acme.post(ctx, order.Finalize, map[string]string{"csr": base64URL.EncodeToString(request)}); err != nil {
		return nil, err
	}
	if content, err = acme.poll(ctx, orderURL); err == nil {
		err = json.Unmarshal(content, &order)
	}
	if err != nil {
		return nil, err
	}
	chain, _, err := acme.post(ctx, order.Certificate, nil)
	return chain, err
}
