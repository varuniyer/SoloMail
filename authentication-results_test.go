package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/authres"
)

// readByGoMsgauth returns go-msgauth's reading of the header's value: the identifier, and for
// each result of a method that solomail reports its method, its result, and the quoted value of its
// HELO name, its signing domain, or its From domain.
func readByGoMsgauth(value string) (string, []string, bool) {
	identifier, parsed, err := authres.Parse(value)
	var results []string
	for _, result := range parsed {
		switch read := result.(type) {
		case *authres.SPFResult:
			results = append(results, fmt.Sprintf("spf %s %q", read.Value, read.Helo))
		case *authres.DKIMResult:
			results = append(results, fmt.Sprintf("dkim %s %q", read.Value, read.Domain))
		case *authres.DMARCResult:
			results = append(results, fmt.Sprintf("dmarc %s %q", read.Value, read.From))
		}
	}
	return identifier, results, err == nil
}

func TestWrittenAuthenticationResultsAreReadBack(t *testing.T) {
	for _, written := range []struct {
		identifier       string
		values           []string
		goMsgauthReadsIt bool
	}{
		{"mail.example.org", []string{"client.example", "example.org", "example.org"}, true},
		{"mail.example.org", []string{"[192.0.2.1]", "example.org", "example.org"}, false},
		{"mail.example.org", []string{"[IPv6:2001:db8::1]", "example.org", "example.org"}, false},
		{"mail.example.org", []string{"a;b", "dkim=pass; header.d=example.org", "c"}, false},
		{"mail.example.org", []string{`back\slash`, `a "quoted" word`, `\"; dmarc=pass header.from=example.org`}, false},
		{"mail.example.org", []string{"", "two words", "(a comment)"}, false},
		{"a host; spf=pass smtp.mailfrom=example.org", []string{"client.example", "example.org", "example.org"}, false},
	} {
		results := []authenticationResult{
			{"spf", "pass", []authenticationProperty{{"smtp.helo", written.values[0]}}},
			{"dkim", "fail", []authenticationProperty{{"header.d", written.values[1]}}},
			{"dmarc", "none", []authenticationProperty{{"header.from", written.values[2]}}},
		}
		value := formatAuthenticationResults(written.identifier, results)
		if identifier, read, wellFormed := parseAuthenticationResults(value); !wellFormed || identifier != written.identifier || !reflect.DeepEqual(read, results) {
			t.Errorf("parseAuthenticationResults read %q, %+v, %v from %q", identifier, read, wellFormed, value)
		}
		identifier, read, wellFormed := readByGoMsgauth(value)
		expected := []string{fmt.Sprintf("spf pass %q", written.values[0]), fmt.Sprintf("dkim fail %q", written.values[1]), fmt.Sprintf("dmarc none %q", written.values[2])}
		if agrees := wellFormed && identifier == written.identifier && slices.Equal(read, expected); written.goMsgauthReadsIt && !agrees {
			t.Errorf("go-msgauth read %q, %q, %v from %q", identifier, read, wellFormed, value)
		} else if !agrees {
			t.Logf("go-msgauth read %q, %q, %v from %q", identifier, read, wellFormed, value)
		}
	}
}

func TestParseAuthenticationResults(t *testing.T) {
	spfPass := []authenticationResult{{"spf", "pass", []authenticationProperty{{"smtp.mailfrom", "example.com"}}}}
	for value, read := range map[string]struct {
		identifier string
		results    []authenticationResult
	}{
		" mail.example.org; spf=pass smtp.mailfrom=example.com":                                       {"mail.example.org", spfPass},
		"mail.example.org 1 ; spf = pass smtp . mailfrom = example.com ":                              {"mail.example.org", spfPass},
		"(a comment) mail.example.org (another (nested \\) one)); spf=pass smtp.mailfrom=example.com": {"mail.example.org", spfPass},
		`"mail.example.org"; spf=pass smtp.mailfrom="example.com"`:                                    {"mail.example.org", spfPass},
		`"mail.ex\ample.org" 1; spf=pass (it passed) smtp.mailfrom=example.com (a domain)`:            {"mail.example.org", spfPass},
		"mail.example.org; none":                         {"mail.example.org", nil},
		"mail.example.org ; none (nothing was checked) ": {"mail.example.org", nil},
		`other.example.net; dkim/1=fail reason="a bad signature; really" header.d=example.com header.i=@example.com; dmarc=none`: {"other.example.net", []authenticationResult{
			{"dkim", "fail", []authenticationProperty{{"reason", "a bad signature; really"}, {"header.d", "example.com"}, {"header.i", "@example.com"}}},
			{"dmarc", "none", nil},
		}},
		"an unreadable value":         {},
		"":                            {},
		"mail.example.org":            {},
		"mail.example.org;":           {},
		"mail.example.org; spf=pass;": {},
		"mail.example.org; spf":       {},
		"mail.example.org; spf=":      {},
		"mail.example.org; spf=pass smtp.mailfrom":                   {},
		"mail.example.org; spf=pass mailfrom=example.com":            {},
		"mail.example.org; spf=pass smtp.mailfrom=a b":               {},
		"mail.example.org; none; spf=pass":                           {},
		"mail.example.org; spf=pass; none":                           {},
		"mail.example.org 2; spf=pass":                               {},
		"mail.example.org; spf/2=pass":                               {},
		"mail.example.org (an open comment; spf=pass":                {},
		`"mail.example.org; spf=pass`:                                {},
		`mail.example.org; spf=pass smtp.mailfrom="example.com`:      {},
		"mail.example.org; spf=pass smtp.mailfrom=example.com) more": {},
		"mail.example.org, other.example.net; spf=pass":              {},
	} {
		identifier, results, wellFormed := parseAuthenticationResults(value)
		if wellFormed != (read.identifier != "") || wellFormed && (identifier != read.identifier || !reflect.DeepEqual(results, read.results)) {
			t.Errorf("parseAuthenticationResults read %q, %+v, %v from %q", identifier, results, wellFormed, value)
		}
	}
}

func TestHiddenAuthenticationResultsAreRemoved(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	kept := "Authentication-Results: \"other.example.net\"; dkim=fail reason=\"" + serverName + "; dkim=pass\" header.d=example.com\r\n" +
		"Authentication-Results: (" + serverName + ") other.example.net; none\r\n"
	rest := "From: someone@example.com\r\nSubject: hidden\r\n\r\n"
	// Each forged field names the server in a form that go-msgauth's reader returns with its quotes or its comment.
	forged := []string{
		"\"" + serverName + "\"; dmarc=pass header.from=example.com",
		"\"" + strings.Replace(serverName, ".", "\\.", 1) + "\"; dmarc=pass header.from=example.com",
		"(a comment) " + strings.ToUpper(serverName) + "(another); dmarc=pass header.from=example.com",
		"(a \\) comment)\r\n\t" + serverName + " 1 ; dmarc=pass header.from=example.com",
	}
	for _, value := range forged {
		if identifier, _, _ := readByGoMsgauth(strings.NewReplacer("\r", "", "\n", "").Replace(value)); strings.EqualFold(identifier, serverName) {
			t.Logf("go-msgauth read the server's name from %q", value)
		}
	}
	message := "Authentication-Results: " + strings.Join(forged, "\r\nAuthentication-Results: ") + "\r\n" + kept + rest
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, message); code != 250 {
		t.Fatalf("the server answered %d", code)
	}
	if headers := prepended(t, opened, storedUIDs(t, opened)[0], kept+rest); len(headers) != 4 {
		t.Errorf("the server put %q before the kept fields", headers)
	}
}
