package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// managementSecret is the secret of the fake account's token that may manage tokens.
const managementSecret = "secret-of-the-management-token"

// startDesec serves a fake deSEC account that holds the zones example.org and example.net on a
// loopback port over TLS, and returns the account and a client under the account's management token.
func startDesec(t *testing.T) (*fakeDesec, desec) {
	account := &fakeDesec{zones: map[string][]desecRRset{"example.org": nil, "example.net": nil}, now: time.Now}
	account.tokens = []*fakeToken{{desecToken: desecToken{ID: "management", Name: "management", AllowedSubnets: everyAddress, Secret: managementSecret}, manages: true}}
	testServer := httptest.NewTLSServer(account)
	t.Cleanup(testServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(testServer.Certificate())
	return account, desec{testServer.URL + "/api/v1", managementSecret, httpsClient(roots)}
}

// serveDesecAnswer serves the handler in deSEC's place and returns a client for it.
func serveDesecAnswer(t *testing.T, handler http.HandlerFunc) desec {
	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(testServer.Certificate())
	return desec{testServer.URL, managementSecret, httpsClient(roots)}
}

func TestZoneOf(t *testing.T) {
	zones := []string{"example.org", "sub.example.org", "example.net"}
	for _, test := range []struct {
		name, zone, subname string
		found               bool
	}{
		{"example.org", "example.org", "", true},
		{"mail.example.org", "example.org", "mail", true},
		{"_25._tcp.mail.sub.example.org", "sub.example.org", "_25._tcp.mail", true},
		{"notexample.org", "", "notexample.org", false},
		{"example.com", "", "example.com", false},
	} {
		zone, subname, found := zoneOf(zones, test.name)
		if zone != test.zone || subname != test.subname || found != test.found {
			t.Errorf("zoneOf(%q) = %q, %q, %v", test.name, zone, subname, found)
		}
	}
}

func TestDesecReadsAndWritesRRsets(t *testing.T) {
	account, managementClient := startDesec(t)
	ctx := context.Background()
	zones, err := managementClient.zones(ctx)
	slices.Sort(zones)
	if err != nil || !slices.Equal(zones, []string{"example.net", "example.org"}) {
		t.Fatalf("zones = %v, %v", zones, err)
	}
	written := desecRRset{"mail", "A", recordTTL, []string{"192.0.2.1"}}
	if err := managementClient.write(ctx, "example.org", []desecRRset{written, {"", "MX", recordTTL, []string{"10 mail.example.org."}}}); err != nil {
		t.Fatal(err)
	}
	// A write without records deletes its RRset and leaves the zone's other RRsets.
	if err := managementClient.write(ctx, "example.org", []desecRRset{{Subname: "", Type: "MX"}}); err != nil {
		t.Fatal(err)
	}
	held, err := managementClient.rrsets(ctx, "example.org")
	if err != nil || len(held) != 1 || held[0].Subname != "mail" || held[0].Type != "A" || held[0].TTL != recordTTL || !slices.Equal(held[0].Records, written.Records) {
		t.Fatalf("rrsets = %v, %v", held, err)
	}
	if err := managementClient.write(ctx, "example.org", []desecRRset{{"mail", "A", recordTTL - 1, written.Records}}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("a TTL below deSEC's minimum: %v", err)
	}
	if _, err := managementClient.rrsets(ctx, "example.com"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a zone of another account: %v", err)
	}
	if want := []string{"PATCH /api/v1/domains/example.org/rrsets/ under management", "PATCH /api/v1/domains/example.org/rrsets/ under management"}; !slices.Equal(account.changes, want) {
		t.Errorf("changes = %v", account.changes)
	}
}

func TestDesecTokenWritesOnlyWhatItsPoliciesAllow(t *testing.T) {
	account, managementClient := startDesec(t)
	ctx := context.Background()
	created, err := managementClient.createToken(ctx, desecToken{Name: "a token of the test"}, [][3]string{{"example.org", "_acme-challenge.mail", "TXT"}})
	if err != nil {
		t.Fatal(err)
	}
	restricted := desec{managementClient.apiURL, created.Secret, managementClient.client}
	allowed := desecRRset{"_acme-challenge.mail", "TXT", recordTTL, []string{`"a value"`}}
	if err := restricted.write(ctx, "example.org", []desecRRset{allowed}); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		zone  string
		rrset desecRRset
	}{
		{"example.org", desecRRset{"_acme-challenge.mail", "A", recordTTL, []string{"192.0.2.1"}}},
		{"example.org", desecRRset{"mail", "TXT", recordTTL, allowed.Records}},
		{"example.net", allowed},
	} {
		if err := restricted.write(ctx, refused.zone, []desecRRset{allowed, refused.rrset}); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("a write of %v in %s: %v", refused.rrset, refused.zone, err)
		}
	}
	// The refused writes came with an allowed one, and a bulk write changes every RRset or none.
	if len(account.zones["example.org"]) != 1 || len(account.zones["example.net"]) != 0 {
		t.Errorf("zones = %v", account.zones)
	}
	if _, err := restricted.tokens(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("a token without the permission to manage tokens lists them: %v", err)
	}
	if _, err := restricted.rrsets(ctx, "example.net"); err != nil {
		t.Errorf("a restricted token reads every zone of the account: %v", err)
	}
	policies, err := managementClient.policies(ctx, created.ID)
	if err != nil || len(policies) != 2 || policies[0].Domain != nil || policies[0].PermWrite || *policies[1].Subname != "_acme-challenge.mail" || !policies[1].PermWrite {
		t.Errorf("policies = %+v, %v", policies, err)
	}
	if err := managementClient.deleteToken(created.ID); err != nil {
		t.Fatal(err)
	}
	if err := restricted.write(ctx, "example.org", []desecRRset{allowed}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a write under a deleted token: %v", err)
	}
}

func TestDesecDeletesATokenWhosePoliciesFail(t *testing.T) {
	account, managementClient := startDesec(t)
	// deSEC refuses a policy for a zone that the account lacks, after it took the default policy.
	_, err := managementClient.createToken(context.Background(), desecToken{Name: "a token of the test"}, [][3]string{{"example.com", "", "MX"}})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("createToken: %v", err)
	}
	if len(account.tokens) != 1 {
		t.Errorf("the account holds %d tokens after the failed creation", len(account.tokens))
	}
}

func TestDesecRefusesAnExpiredTokenAndAnotherAddress(t *testing.T) {
	account, managementClient := startDesec(t)
	ctx := context.Background()
	now := time.Now()
	account.now = func() time.Time { return now }
	maxAge := "04:00:00"
	aging, err := managementClient.createToken(ctx, desecToken{Name: "a token that ages", MaxAge: &maxAge}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 192.0.2.1 is an address of the documentation, and the test's requests come from loopback.
	elsewhere, err := managementClient.createToken(ctx, desecToken{Name: "a token of another address", AllowedSubnets: []string{"192.0.2.1/32"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (desec{managementClient.apiURL, aging.Secret, managementClient.client}).zones(ctx); err != nil {
		t.Errorf("a token within its max_age: %v", err)
	}
	now = now.Add(4 * time.Hour)
	for _, token := range []desecToken{aging, elsewhere} {
		if _, err := (desec{managementClient.apiURL, token.Secret, managementClient.client}).zones(ctx); err == nil || !strings.Contains(err.Error(), "401") {
			t.Errorf("%s: %v", token.Name, err)
		}
	}
	unreadable := "four hours"
	if _, err := managementClient.createToken(ctx, desecToken{Name: "a token of the test", MaxAge: &unreadable}, nil); err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("a max_age outside deSEC's format: %v", err)
	}
}

func TestDesecWaitsAsLongAsA429AnswerSays(t *testing.T) {
	account, managementClient := startDesec(t)
	account.throttled = 1
	begun := time.Now()
	if _, err := managementClient.zones(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(begun); waited < time.Second {
		t.Errorf("the request came again after %v, and the answer asked for one second", waited)
	}
	// A 429 answer without a wait is an error, and so is one whose wait outlasts the context.
	withoutWait := serveDesecAnswer(t, func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTooManyRequests) })
	if _, err := withoutWait.zones(context.Background()); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("a 429 answer without Retry-After: %v", err)
	}
	account.throttled = 1
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := managementClient.zones(ctx); err != context.DeadlineExceeded {
		t.Errorf("a wait that outlasts the context: %v", err)
	}
}

func TestDesecRefusesHostileAnswers(t *testing.T) {
	ctx := context.Background()
	oversized := serveDesecAnswer(t, func(writer http.ResponseWriter, _ *http.Request) {
		writer.Write([]byte(`["` + strings.Repeat("a", responseBytes) + `"]`))
	})
	if _, err := oversized.zones(ctx); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("an answer above responseBytes: %v", err)
	}
	malformed := serveDesecAnswer(t, func(writer http.ResponseWriter, _ *http.Request) { writer.Write([]byte(`[{"name": 1`)) })
	if _, err := malformed.zones(ctx); err == nil {
		t.Error("zones read malformed JSON")
	}
	// A client that followed the redirect would return the zone of the path that it names.
	redirecting := serveDesecAnswer(t, func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/domains/" {
			http.Redirect(writer, request, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		writer.Write([]byte(`[{"name": "followed.example"}]`))
	})
	if zones, err := redirecting.zones(ctx); err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("a redirect: %v, %v", zones, err)
	}
	if _, err := (desec{"http://127.0.0.1:1", managementSecret, redirecting.client}).zones(ctx); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("an API over plain HTTP: %v", err)
	}
	release := make(chan struct{})
	defer close(release)
	slow := serveDesecAnswer(t, func(http.ResponseWriter, *http.Request) { <-release })
	if slow.client.Timeout == 0 {
		t.Fatal("httpsClient sets no timeout")
	}
	slow.client.Timeout = 200 * time.Millisecond
	if _, err := slow.zones(ctx); err == nil || !strings.Contains(err.Error(), "Timeout") {
		t.Errorf("an answer that never comes: %v", err)
	}
}

func TestDesecRRsetWithNoRecordsEncodesAnEmptyArray(t *testing.T) {
	encoded, err := json.Marshal(desecRRset{Subname: "www", Type: "A", TTL: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"subname":"www","type":"A","ttl":3600,"records":[]}`; string(encoded) != want {
		t.Fatalf("encoded %s, want %s", encoded, want)
	}
}
