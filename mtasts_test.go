package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMTASTSPolicy(t *testing.T) {
	policy, err := mtaSTSPolicy("enforce", "mail.example.org", 604800)
	if want := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.org\r\nmax_age: 604800\r\n"; policy != want || err != nil {
		t.Fatalf("mtaSTSPolicy = %q, %v", policy, err)
	}
	for _, refused := range [][2]any{{"report", 604800}, {"enforce", -1}, {"enforce", 31557601}} {
		if policy, err := mtaSTSPolicy(refused[0].(string), "mail.example.org", refused[1].(int)); err == nil {
			t.Errorf("mtaSTSPolicy took %v and returned %q", refused, policy)
		}
	}
}

func TestMTASTSHandlerServesThePolicyAtItsPath(t *testing.T) {
	policy, _ := mtaSTSPolicy("testing", "mail.example.org", 86400)
	served := httptest.NewServer(mtaSTSHandler(policy))
	defer served.Close()
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/.well-known/mta-sts.txt", http.StatusOK},
		{http.MethodPost, "/.well-known/mta-sts.txt", http.StatusMethodNotAllowed},
		{http.MethodGet, "/.well-known/other", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
	} {
		request, _ := http.NewRequest(test.method, served.URL+test.path, nil)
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
