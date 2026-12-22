package main

import (
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
)

// policyOfFlags returns the policy that the two flags of mtaSTSFlags give for the host name.
func policyOfFlags(mode, hostname string, maxAge int) (string, error) {
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	policy := mtaSTSFlags(flags)
	if err := flags.Parse([]string{"-mta-sts-mode", mode, "-mta-sts-max-age", strconv.Itoa(maxAge)}); err != nil {
		return "", err
	}
	return policy(hostname)
}

func TestMTASTSPolicyAndItsID(t *testing.T) {
	policy, err := policyOfFlags("enforce", "mail.example.org", 604800)
	if want := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.org\r\nmax_age: 604800\r\n"; policy != want || err != nil {
		t.Fatalf("the policy = %q, %v", policy, err)
	}
	// RFC 8461 section 3.1 gives an id 1 to 32 letters and digits.
	id := mtaSTSID(policy)
	if !regexp.MustCompile(`^[a-z0-9]{32}$`).MatchString(id) || id != mtaSTSID(policy) {
		t.Errorf("mtaSTSID = %q", id)
	}
	for _, changed := range [][3]any{{"testing", "mail.example.org", 604800}, {"enforce", "mail.example.net", 604800}, {"enforce", "mail.example.org", 604801}} {
		other, err := policyOfFlags(changed[0].(string), changed[1].(string), changed[2].(int))
		if err != nil || mtaSTSID(other) == id {
			t.Errorf("the policy of %v has the id %q, %v", changed, mtaSTSID(other), err)
		}
	}
	for _, refused := range [][2]any{{"report", 604800}, {"enforce", -1}, {"enforce", 31557601}} {
		if policy, err := policyOfFlags(refused[0].(string), "mail.example.org", refused[1].(int)); err == nil {
			t.Errorf("mtaSTSFlags took %v and returned %q", refused, policy)
		}
	}
}

func TestMTASTSHandlerServesThePolicyAtItsPath(t *testing.T) {
	policy, _ := policyOfFlags("testing", "mail.example.org", 86400)
	testServer := httptest.NewServer(mtaSTSHandler(policy))
	defer testServer.Close()
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/.well-known/mta-sts.txt", http.StatusOK},
		{http.MethodPost, "/.well-known/mta-sts.txt", http.StatusMethodNotAllowed},
		{http.MethodGet, "/.well-known/other", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
	} {
		request, _ := http.NewRequest(test.method, testServer.URL+test.path, nil)
		// A web server that proxies the listener sends the name of the policy's domain as the host.
		request.Host = "mta-sts.example.net"
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != test.status || test.status == http.StatusOK && (string(body) != policy || response.Header.Get("Content-Type") != "text/plain") {
			t.Errorf("%s %s = %d, %q", test.method, test.path, response.StatusCode, body)
		}
	}
}
