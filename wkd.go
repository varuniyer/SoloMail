package main

import (
	"bytes"
	"errors"
	"net/http"
)

// openPGPPublicKey returns the content of a public key file in OpenPGP's binary format, which Web Key Directory
// serves. A transferable public key starts with a Public-Key packet (RFC 9580 sections 4.2 and 10.1), whose first
// byte is 0x98 to 0x9b in the legacy format and 0xc6 in the current one, and a secret key starts with another.
func openPGPPublicKey(content []byte) ([]byte, error) {
	if bytes.HasPrefix(content, []byte{0xc6}) || len(content) > 0 && content[0]&0xfc == 0x98 {
		return content, nil
	}
	return nil, errors.New("-pgp-public-key takes a public key in binary form, as \"gpg --export <address>\" writes it, without --armor.")
}

// addWKDHandlers serves the key and the policy file of Web Key Directory's advanced method
// (draft-koch-openpgp-webkey-service) for every domain and every hash of a local part. A client takes from the key
// only a user ID that holds the address it asked for.
func addWKDHandlers(router *http.ServeMux, publicKey []byte) {
	// A web mail client on another origin reads both files.
	serve := func(contentType string, body []byte) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Type", contentType)
			writer.Header().Set("Access-Control-Allow-Origin", "*")
			writer.Write(body)
		}
	}
	router.HandleFunc("GET /.well-known/openpgpkey/{domain}/policy", serve("text/plain", nil))
	router.HandleFunc("GET /.well-known/openpgpkey/{domain}/hu/{hash}", serve("application/octet-stream", publicKey))
}
