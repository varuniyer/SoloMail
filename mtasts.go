package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net/http"
	"slices"
)

// mtaSTSFlags gives the flag set the two flags of the MTA-STS policy and returns a function for
// the parsed flags, which returns the policy file of RFC 8461 section 3.2 with the host name as
// the one MX host.
func mtaSTSFlags(flags *flag.FlagSet) func(hostname string) (string, error) {
	mode := flags.String("mta-sts-mode", "enforce", "mode of the MTA-STS policy: enforce, testing, or none")
	maxAge := flags.Int("mta-sts-max-age", 604800, "number of seconds that a sender may cache the MTA-STS policy")
	return func(hostname string) (string, error) {
		if !slices.Contains([]string{"enforce", "testing", "none"}, *mode) || *maxAge < 0 || *maxAge > 31557600 {
			return "", fmt.Errorf("An MTA-STS policy takes the mode enforce, testing, or none and a max_age from 0 to 31557600, and the flags give %q and %d.", *mode, *maxAge)
		}
		return fmt.Sprintf("version: STSv1\r\nmode: %s\r\nmx: %s\r\nmax_age: %d\r\n", *mode, hostname, *maxAge), nil
	}
}

// mtaSTSID returns the id of the policy's TXT record. A sender fetches the policy again when the
// id changes (RFC 8461 section 3.1).
func mtaSTSID(policy string) string {
	policyDigest := sha256.Sum256([]byte(policy))
	return hex.EncodeToString(policyDigest[:16])
}

// mtaSTSHandler serves the policy at the path that RFC 8461 section 3.3 gives, under each host name.
func mtaSTSHandler(policy string) *http.ServeMux {
	router := http.NewServeMux()
	router.HandleFunc("GET /.well-known/mta-sts.txt", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		writer.Write([]byte(policy))
	})
	return router
}
