package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	cryptorand "crypto/rand"

	"github.com/emersion/go-msgauth/dkim"
)

// rsaSigningKey makes an RSA key of the size and returns it with the TXT record that publishes it.
func rsaSigningKey(t *testing.T, bits int) (crypto.Signer, string) {
	key, err := rsa.GenerateKey(cryptorand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(encoded)
}

// verifiedBySolomail returns the results of verifyDKIM for the message's signatures with the resolver's TXT records.
func verifiedBySolomail(resolver fakeResolver, message string) []dkimVerification {
	fields, afterHeader, _ := splitHeader([]byte(message))
	return verifyDKIM(func(name string) ([]string, error) { return resolver.LookupTXT(context.Background(), name) }, fields, afterHeader, time.Now())
}

// taggedBody is the body of the message that signedWithTags signs.
const taggedBody = "The first line.\r\nThe second line.\r\n"

// signedWithTags returns a message under a DKIM-Signature field that holds the tags, a bh tag
// where the tags have none, and the key's signature in the b tag. The test writes the message's
// relaxed form itself, which the tags must be in as well.
func signedWithTags(t *testing.T, key crypto.Signer, tags string) string {
	if !strings.Contains(tags, "bh=") {
		tags += "; bh=" + base64.StdEncoding.EncodeToString(sha256Of([]byte(taggedBody)))
	}
	tags += "; b="
	hashFunction := crypto.Hash(0)
	if _, isRSA := key.(*rsa.PrivateKey); isRSA {
		hashFunction = crypto.SHA256
	}
	signature, err := key.Sign(cryptorand.Reader, sha256Of([]byte("from:someone@example.org\r\nsubject:tags\r\ndkim-signature:"+tags)), hashFunction)
	if err != nil {
		t.Fatal(err)
	}
	return "DKIM-Signature:" + tags + base64.StdEncoding.EncodeToString(signature) + "\r\nFrom: someone@example.org\r\nSubject:\ttags \r\n\r\n" + taggedBody
}

func TestDKIMSignatureTags(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	ed25519SigningKey, ed25519Record := signingKey(t)
	rsaKey, rsaRecord := rsaSigningKey(t, 1024)
	smallKey, smallRecord := rsaSigningKey(t, 512)
	resolver := fakeResolver{records: map[string][]string{
		"ed._domainkey.example.org":      {ed25519Record},
		"rsa._domainkey.example.org":     {rsaRecord},
		"small._domainkey.example.org":   {smallRecord},
		"revoked._domainkey.example.org": {"v=DKIM1; k=ed25519; p="},
		"two._domainkey.example.org":     {ed25519Record, ed25519Record},
		"strict._domainkey.example.org":  {ed25519Record + "; t=s"},
		"sha1._domainkey.example.org":    {ed25519Record + "; h=sha1"},
		"other._domainkey.example.org":   {ed25519Record + "; s=other"},
		"version._domainkey.example.org": {strings.Replace(ed25519Record, "DKIM1", "DKIM2", 1)},
		"twice._domainkey.example.org":   {ed25519Record + "; k=ed25519"},
		"broken._domainkey.example.org":  {"v=DKIM1; k=rsa; p=AAAA"},
	}}
	ed25519Tags := "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; h=from:subject; s="
	past, future := time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix()
	for _, checked := range []struct {
		key    crypto.Signer
		tags   string
		result string
	}{
		{ed25519SigningKey, ed25519Tags + "ed", "pass"},
		{rsaKey, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; h=from:subject; s=rsa", "pass"},
		{rsaKey, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; h=from:subject; s=ed", "permerror"},
		{ed25519SigningKey, ed25519Tags + "rsa", "permerror"},
		{smallKey, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; h=from:subject; s=small", "permerror"},
		{rsaKey, "v=1; a=rsa-sha1; c=relaxed/relaxed; d=example.org; h=from:subject; s=rsa", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; l=35", "pass"},
		{ed25519SigningKey, ed25519Tags + "ed; l=34", "policy"},
		{ed25519SigningKey, ed25519Tags + "ed; l=17", "policy"},
		{ed25519SigningKey, ed25519Tags + "ed; l=0", "policy"},
		{ed25519SigningKey, ed25519Tags + "ed; l=36", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; l=-1", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; s=ed", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; d=example.org", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; ;", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; =1", "permerror"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "v=1", "v=2", 1) + "ed", "permerror"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "v=1; ", "", 1) + "ed", "permerror"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "h=from:subject", "h=subject", 1) + "ed", "permerror"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "c=relaxed/relaxed", "c=relaxed/other", 1) + "ed", "permerror"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "c=relaxed/relaxed", "c=relaxed", 1) + "ed", "pass"},
		{ed25519SigningKey, strings.Replace(ed25519Tags, "c=relaxed/relaxed", "c=relaxed/", 1) + "ed", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; bh=AAAA", "fail"},
		{ed25519SigningKey, ed25519Tags + "ed; bh=A", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; i=@sub.example.org", "pass"},
		{ed25519SigningKey, ed25519Tags + "ed; i=@example.com", "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; i=@notexample.org", "permerror"},
		{ed25519SigningKey, ed25519Tags + "strict; i=@sub.example.org", "permerror"},
		{ed25519SigningKey, ed25519Tags + "strict; i=someone@example.org", "pass"},
		{ed25519SigningKey, ed25519Tags + "ed; q=dns/txt", "pass"},
		{ed25519SigningKey, ed25519Tags + "ed; q=other", "permerror"},
		{ed25519SigningKey, fmt.Sprintf("%sed; x=%d", ed25519Tags, future), "pass"},
		{ed25519SigningKey, fmt.Sprintf("%sed; x=%d", ed25519Tags, past), "permerror"},
		{ed25519SigningKey, ed25519Tags + "ed; x=later", "permerror"},
		{ed25519SigningKey, ed25519Tags + "revoked", "permerror"},
		{ed25519SigningKey, ed25519Tags + "two", "permerror"},
		{ed25519SigningKey, ed25519Tags + "absent", "permerror"},
		{ed25519SigningKey, ed25519Tags + "sha1", "permerror"},
		{ed25519SigningKey, ed25519Tags + "other", "permerror"},
		{ed25519SigningKey, ed25519Tags + "version", "permerror"},
		{ed25519SigningKey, ed25519Tags + "twice", "permerror"},
		{rsaKey, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; h=from:subject; s=broken", "permerror"},
	} {
		verifications := verifiedBySolomail(resolver, signedWithTags(t, checked.key, checked.tags))
		if len(verifications) != 1 || verifications[0].result != checked.result {
			t.Errorf("the tags %q got %+v in place of %s", checked.tags, verifications, checked.result)
		}
	}
}

func TestDKIMVerifiesTheFirstTenSignatures(t *testing.T) {
	key, record := signingKey(t)
	resolver := fakeResolver{records: map[string][]string{"selector._domainkey.example.org": {record}}}
	message := signed(t, key, "example.org", "From: someone@example.org\r\n\r\nThe body.\r\n")
	for range 11 {
		message = "DKIM-Signature: v=1\r\n" + message
	}
	verifications := verifiedBySolomail(resolver, message)
	if len(verifications) != 10 || verifications[9].result != "permerror" {
		t.Errorf("the message got %+v", verifications)
	}
}

func TestDKIMAgreesWithAnotherImplementationOnGeneratedMessages(t *testing.T) {
	ed25519SigningKey, ed25519Record := signingKey(t)
	rsaKey, rsaRecord := rsaSigningKey(t, 2048)
	resolver := fakeResolver{records: map[string][]string{"ed._domainkey.example.org": {ed25519Record}, "rsa._domainkey.example.org": {rsaRecord}}}
	lookupTXT := func(name string) ([]string, error) { return resolver.LookupTXT(context.Background(), name) }
	randomSource := rand.New(rand.NewPCG(3, 4))
	space := func() string { return randomChoice(randomSource, "", " ", "  ", "\t", " \t ", "\r\n ", " \r\n\t") }
	results := map[string]int{}
	for index := range 3000 {
		message := "From:" + space() + "someone@example.org" + space() + "\r\n"
		for range randomSource.IntN(5) {
			message += randomChoice(randomSource, "Subject", "SUBJECT", "To", "X-Other", "Cc") + randomChoice(randomSource, "", " ") + ":" + space() + "a" + space() + "value" + randomChoice(randomSource, "", " ", "\t") + "\r\n"
		}
		message += "\r\n"
		for range randomSource.IntN(5) {
			message += randomChoice(randomSource, "", " ", "A line.", "A  line with\tspaces. ", ".", "\t") + "\r\n"
		}
		message += randomChoice(randomSource, "", "", "The last line lacks its line break.")

		canonicalization := func() dkim.Canonicalization {
			return randomChoice(randomSource, dkim.CanonicalizationSimple, dkim.CanonicalizationRelaxed)
		}
		selector, key := "ed", ed25519SigningKey
		if index%20 == 0 {
			selector, key = "rsa", rsaKey
		}
		var signedByGoMsgauth strings.Builder
		if err := dkim.Sign(&signedByGoMsgauth, strings.NewReader(message), &dkim.SignOptions{Domain: "example.org", Selector: selector, Signer: key,
			HeaderCanonicalization: canonicalization(), BodyCanonicalization: canonicalization()}); err != nil {
			t.Fatal(err)
		}
		fields, afterHeader, _ := splitHeader([]byte(message))
		signatureField, err := dkimSigner{"example.org", selector, key}.signatureField(fields, afterHeader, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for signer, signedMessage := range map[string]string{"go-msgauth": signedByGoMsgauth.String(), "solomail": signatureField + message} {
			header, body, _ := strings.Cut(signedMessage, "\r\n\r\n")
			change := randomChoice(randomSource, "none", "none", "body text", "body spaces", "body blank lines", "header spaces", "header name", "header value", "field above", "field below", "signature spaces", "signature domain")
			switch change {
			case "body text":
				body += "more"
			case "body spaces":
				body = strings.ReplaceAll(body, " ", "  ")
			case "body blank lines":
				body += randomChoice(randomSource, "\r\n", "\r\n\r\n")
			case "header spaces":
				header = strings.Replace(header, "someone@example.org", " someone@example.org\t", 1)
			case "header name":
				header = strings.Replace(header, "From:", "FROM:", 1)
			case "header value":
				header = strings.Replace(header, "someone@", "another@", 1)
			case "field above":
				header = randomChoice(randomSource, "Subject", "From", "X-New") + ": added\r\n" + header
			case "field below":
				header += "\r\n" + randomChoice(randomSource, "Subject", "From", "X-New") + ": added"
			case "signature spaces":
				header = strings.Replace(header, "; d=example.org", ";\r\n\td = example.org ", 1)
			case "signature domain":
				header = strings.Replace(header, "d=example.org", "d=example.net", 1)
			}
			changed := header + "\r\n\r\n" + body
			byGoMsgauth, err := dkim.VerifyWithOptions(strings.NewReader(changed), &dkim.VerifyOptions{LookupTXT: lookupTXT})
			bySolomail := verifiedBySolomail(resolver, changed)
			if err != nil || len(byGoMsgauth) != 1 || len(bySolomail) != 1 {
				t.Fatalf("the message %q got %d and %d verifications, %v", changed, len(byGoMsgauth), len(bySolomail), err)
			}
			if passes := bySolomail[0].result == "pass"; passes != (byGoMsgauth[0].Err == nil) || change == "none" && !passes {
				t.Errorf("verifyDKIM returned %s and go-msgauth %v after the change %q for %q", bySolomail[0].result, byGoMsgauth[0].Err, change, changed)
			}
			results[signer+" "+change+" "+bySolomail[0].result]++
		}
	}
	t.Logf("the generated messages had the results %v", results)
}

func TestDKIMCanonicalBody(t *testing.T) {
	for _, checked := range []struct {
		afterHeader, simple, relaxed string
	}{
		{"", "\r\n", ""},
		{"\r\n", "\r\n", ""},
		{"\r\n\r\n\r\n", "\r\n", ""},
		{"\r\n \t\r\n", " \t\r\n", ""},
		{"\r\ntext", "text\r\n", "text\r\n"},
		{"\r\n a \t b \r\n\r\n", " a \t b \r\n", " a b\r\n"},
		{"\r\nbare\nbreaks\r \r\n", "bare\nbreaks\r \r\n", "bare\nbreaks\r\r\n"},
	} {
		for form, expected := range map[bool]string{false: checked.simple, true: checked.relaxed} {
			if canonical := dkimCanonicalBody([]byte(checked.afterHeader), form); string(canonical) != expected {
				t.Errorf("the body %q in the relaxed form (%t) is %q in place of %q", checked.afterHeader, form, canonical, expected)
			}
		}
	}
}
