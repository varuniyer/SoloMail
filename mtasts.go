package main

import (
	"fmt"
	"net/http"
	"slices"
)

// mtaSTSPolicy returns the policy file of RFC 8461 section 3.2 that names the host name as the one
// MX host. A policy takes a mode of that section and a max_age of at most 31557600 seconds.
func mtaSTSPolicy(mode, hostname string, maxAge int) (string, error) {
	if !slices.Contains([]string{"enforce", "testing", "none"}, mode) || maxAge < 0 || maxAge > 31557600 {
		return "", fmt.Errorf("An MTA-STS policy takes the mode enforce, testing, or none and a max_age from 0 to 31557600, and the flags give %q and %d.", mode, maxAge)
	}
	return fmt.Sprintf("version: STSv1\r\nmode: %s\r\nmx: %s\r\nmax_age: %d\r\n", mode, hostname, maxAge), nil
}

// mtaSTSHandler serves the policy at the path that RFC 8461 section 3.3 gives, under each host name.
func mtaSTSHandler(policy string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/mta-sts.txt", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		writer.Write([]byte(policy))
	})
	return mux
}
