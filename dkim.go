package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	whitespaceRun = regexp.MustCompile(`[ \t]+`)
	// signatureValue matches the b tag of a DKIM-Signature field's value with the white space around the tag's value.
	signatureValue = regexp.MustCompile(`((?:^|;)[ \t\r\n]*b[ \t\r\n]*=)[^;]*`)
)

// dkimTags returns the tags of a DKIM-Signature field's value or of a key record, and false for a
// list that is malformed or that names a tag twice (RFC 6376 section 3.2).
func dkimTags(list string) (map[string]string, bool) {
	tags := map[string]string{}
	specifications := strings.Split(list, ";")
	for index, specification := range specifications {
		name, value, found := strings.Cut(specification, "=")
		name = strings.Trim(name, " \t")
		_, repeated := tags[name]
		if index == len(specifications)-1 && strings.Trim(specification, " \t") == "" && index > 0 {
			break
		}
		if !found || repeated || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`).MatchString(name) {
			return nil, false
		}
		tags[name] = strings.Trim(value, " \t")
	}
	return tags, true
}

func sha256Of(content []byte) []byte {
	hash := sha256.Sum256(content)
	return hash[:]
}

// dkimCanonicalBody returns the body in the canonical form, relaxed or simple (RFC 6376 section
// 3.4). The body follows the line break of the header's empty line.
func dkimCanonicalBody(afterHeader []byte, relaxed bool) []byte {
	body := bytes.TrimPrefix(bytes.TrimPrefix(afterHeader, []byte("\r")), []byte("\n"))
	if relaxed {
		canonical := make([]byte, 0, len(body)+2)
		for more := true; more; {
			var line []byte
			line, body, more = bytes.Cut(body, []byte("\r\n"))
			spaced := false
			for _, octet := range line {
				if octet == ' ' || octet == '\t' {
					spaced = true
					continue
				}
				if spaced {
					canonical, spaced = append(canonical, ' '), false
				}
				canonical = append(canonical, octet)
			}
			if more {
				canonical = append(canonical, "\r\n"...)
			}
		}
		body = canonical
	}
	for bytes.HasSuffix(body, []byte("\r\n")) {
		body = body[:len(body)-2]
	}
	if len(body) == 0 && relaxed {
		return nil
	}
	return append(body[:len(body):len(body)], "\r\n"...)
}

// dkimHeaderHash returns the SHA-256 hash that a signature signs (RFC 6376 section 3.7): for each
// signed name the lowest field of that name that an earlier name left, then the signature's own
// field with an empty b tag and without its last line break, all in the canonical form.
func dkimHeaderHash(fields []headerField, signedNames []string, signatureField headerField, relaxed bool) []byte {
	canonical := func(field headerField) string {
		if relaxed {
			return field.name + ":" + strings.Trim(whitespaceRun.ReplaceAllString(field.value, " "), " ") + "\r\n"
		}
		return string(field.bytes)
	}
	remaining := map[string][]headerField{}
	for _, field := range fields {
		remaining[field.name] = append(remaining[field.name], field)
	}
	var signed []byte
	for _, signedName := range signedNames {
		name := strings.ToLower(strings.Trim(signedName, " \t"))
		if left := remaining[name]; len(left) > 0 {
			signed = append(signed, canonical(left[len(left)-1])...)
			remaining[name] = left[:len(left)-1]
		}
	}
	name, value, _ := strings.Cut(string(signatureField.bytes), ":")
	signatureField.value = signatureValue.ReplaceAllString(signatureField.value, "$1")
	signatureField.bytes = []byte(name + ":" + signatureValue.ReplaceAllString(value, "$1"))
	return sha256Of(append(signed, strings.TrimSuffix(canonical(signatureField), "\r\n")...))
}

// dkimRSABits is the size of the smallest RSA key that signs or verifies (RFC 8301 section 3.2).
const dkimRSABits = 1024

func dkimRSAKey(key any) (*rsa.PublicKey, bool) {
	rsaKey, isRSA := key.(*rsa.PublicKey)
	return rsaKey, isRSA && rsaKey != nil && rsaKey.N.BitLen() >= dkimRSABits
}

// tagOr returns the value of the named tag, or the default that RFC 6376 gives the tag where the list leaves it out.
func tagOr(tags map[string]string, name, absent string) string {
	if value, stated := tags[name]; stated {
		return value
	}
	return absent
}

// A dkimVerification is the result of one DKIM-Signature field for the domain of its d tag:
// "pass", "fail", "policy", "temperror", or "permerror".
type dkimVerification struct {
	domain string
	result string
}

// verifyDKIM verifies the first ten DKIM-Signature fields, which bounds the work that one message
// asks for. A signature whose l tag leaves a part of the body unsigned gets "policy", and one with
// SHA-1 gets "permerror" (RFC 8301 section 3.1).
func verifyDKIM(lookupTXT func(name string) ([]string, error), fields []headerField, afterHeader []byte, now time.Time) []dkimVerification {
	var verifications []dkimVerification
	for _, field := range fields {
		if field.name != "dkim-signature" || len(verifications) == 10 {
			continue
		}
		tags, wellFormed := dkimTags(field.value)
		verifications = append(verifications, dkimVerification{tags["d"], "permerror"})
		last := &verifications[len(verifications)-1]

		unspaced := strings.NewReplacer(" ", "", "\t", "")
		signature, signatureErr := base64.StdEncoding.DecodeString(unspaced.Replace(tags["b"]))
		bodyHash, bodyHashErr := base64.StdEncoding.DecodeString(unspaced.Replace(tags["bh"]))
		signedNames := strings.Split(tags["h"], ":")
		// A c tag that names one form leaves the body in the simple form (RFC 6376 section 3.5).
		headerForm, bodyForm, bothStated := strings.Cut(tagOr(tags, "c", "simple/simple"), "/")
		if !bothStated {
			bodyForm = "simple"
		}
		identityDomain := tagOr(tags, "i", "@"+tags["d"])
		identityDomain = identityDomain[strings.LastIndex(identityDomain, "@")+1:]
		expiry, expiryErr := strconv.ParseUint(tags["x"], 10, 63)
		_, expires := tags["x"]
		_, limited := tags["l"]
		signedLength, lengthErr := strconv.ParseUint(tags["l"], 10, 63)
		forms := []string{"simple", "relaxed"}
		if !wellFormed || tags["v"] != "1" || signatureErr != nil || bodyHashErr != nil || tags["d"] == "" || tags["s"] == "" ||
			tags["a"] != "rsa-sha256" && tags["a"] != "ed25519-sha256" ||
			!slices.Contains(forms, headerForm) || !slices.Contains(forms, bodyForm) ||
			!slices.ContainsFunc(signedNames, func(name string) bool { return strings.EqualFold(strings.Trim(name, " \t"), "from") }) ||
			!strings.HasSuffix("."+strings.ToLower(identityDomain), "."+strings.ToLower(tags["d"])) ||
			!slices.Contains(strings.Split(unspaced.Replace(tagOr(tags, "q", "dns/txt")), ":"), "dns/txt") ||
			expires && (expiryErr != nil || int64(expiry) < now.Unix()) || limited && lengthErr != nil {
			continue
		}
		canonicalBody := dkimCanonicalBody(afterHeader, bodyForm == "relaxed")
		if limited && signedLength != uint64(len(canonicalBody)) {
			if signedLength < uint64(len(canonicalBody)) {
				last.result = "policy"
			}
			continue
		}
		if !bytes.Equal(sha256Of(canonicalBody), bodyHash) {
			last.result = "fail"
			continue
		}

		records, err := lookupTXT(tags["s"] + "._domainkey." + tags["d"])
		if err != nil && !notFound(err) {
			last.result = "temperror"
			continue
		}
		if len(records) != 1 {
			continue
		}
		key, keyWellFormed := dkimTags(records[0])
		encodedKey, err := base64.StdEncoding.DecodeString(unspaced.Replace(key["p"]))
		if !keyWellFormed || err != nil || len(encodedKey) == 0 || tagOr(key, "v", "DKIM1") != "DKIM1" ||
			!slices.Contains(strings.Split(unspaced.Replace(tagOr(key, "h", "sha256")), ":"), "sha256") ||
			!slices.ContainsFunc(strings.Split(unspaced.Replace(tagOr(key, "s", "*")), ":"), func(service string) bool { return service == "*" || service == "email" }) ||
			slices.Contains(strings.Split(unspaced.Replace(key["t"]), ":"), "s") && !strings.EqualFold(identityDomain, tags["d"]) {
			continue
		}
		headerHash := dkimHeaderHash(fields, signedNames, field, headerForm == "relaxed")
		switch {
		case tags["a"] == "ed25519-sha256" && key["k"] == "ed25519" && len(encodedKey) == ed25519.PublicKeySize:
			if ed25519.Verify(encodedKey, headerHash, signature) {
				last.result = "pass"
			} else {
				last.result = "fail"
			}
		case tags["a"] == "rsa-sha256" && tagOr(key, "k", "rsa") == "rsa":
			parsed, err := x509.ParsePKIXPublicKey(encodedKey)
			if err != nil {
				parsed, err = x509.ParsePKCS1PublicKey(encodedKey)
			}
			if rsaKey, longEnough := dkimRSAKey(parsed); err == nil && longEnough {
				if rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, headerHash, signature) == nil {
					last.result = "pass"
				} else {
					last.result = "fail"
				}
			}
		}
	}
	return verifications
}

// signedHeaderNames are the names in the h tag of a submitted message's signature. The signature
// covers each named field once, and a name whose field is absent or that stands twice makes a
// field that joins the message later break the signature (RFC 6376 section 5.4).
const signedHeaderNames = "From:From:Reply-To:To:Cc:Subject:Date:Message-ID:In-Reply-To:References:MIME-Version:Content-Type:Content-Transfer-Encoding"

// A dkimSigner signs submitted messages for the domain, which publishes the key under the selector.
type dkimSigner struct {
	domain   string
	selector string
	key      crypto.Signer
}

// signatureField returns the DKIM-Signature field of a message with the header's fields and the
// rest of the message, in the relaxed canonical forms.
func (signer dkimSigner) signatureField(fields []headerField, afterHeader []byte, now time.Time) (string, error) {
	algorithm, hashFunction := "ed25519-sha256", crypto.Hash(0)
	_, longEnoughRSA := dkimRSAKey(signer.key.Public())
	if longEnoughRSA {
		algorithm, hashFunction = "rsa-sha256", crypto.SHA256
	}
	if _, isEd25519 := signer.key.Public().(ed25519.PublicKey); !isEd25519 && !longEnoughRSA {
		return "", fmt.Errorf("The DKIM key must be an Ed25519 key or an RSA key of %d bits or more.", dkimRSABits)
	}
	tags := fmt.Sprintf(" a=%s; c=relaxed/relaxed; d=%s; s=%s; t=%d; v=1;\r\n\th=%s;\r\n\tbh=%s;\r\n\tb=",
		algorithm, signer.domain, signer.selector, now.Unix(), signedHeaderNames, base64.StdEncoding.EncodeToString(sha256Of(dkimCanonicalBody(afterHeader, true))))
	signature, err := signer.key.Sign(rand.Reader, dkimHeaderHash(fields, strings.Split(signedHeaderNames, ":"),
		headerField{name: "dkim-signature", value: strings.ReplaceAll(tags, "\r\n", "")}, true), hashFunction)
	return "DKIM-Signature:" + tags + base64.StdEncoding.EncodeToString(signature) + "\r\n", err
}
