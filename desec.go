package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// responseBytes is the size of the largest response body that solomail reads from deSEC.
const responseBytes = 1 << 20

// recordTTL is the TTL in seconds of each RRset that solomail writes, which is the smallest TTL
// that deSEC accepts for a zone without an exception.
const recordTTL = 3600

// httpsClient returns a client that ends a request after 30 seconds, returns a redirect's answer
// to its caller as it came, and verifies a server against the roots, or against the system's roots
// when roots is nil.
func httpsClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ResponseHeaderTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// A desec sends requests to deSEC's API under one token. apiURL is the API's URL up to its last path
// segment, as in "https://desec.io/api/v1".
type desec struct {
	apiURL string
	token  string
	client *http.Client
}

// A desecRRset is deSEC's JSON for the records of one type at one name of a zone. An empty Subname
// names the zone's apex, and a write with no Records deletes the RRset.
type desecRRset struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

// MarshalJSON writes an empty array for no Records, because deSEC deletes an RRset only for
// "records": [] (its RRset documentation), and a nil slice would encode as null.
func (rrset desecRRset) MarshalJSON() ([]byte, error) {
	type plain desecRRset
	if rrset.Records == nil {
		rrset.Records = []string{}
	}
	return json.Marshal(plain(rrset))
}

// A desecToken is deSEC's JSON for a token. Secret holds the secret in the answer that creates the
// token, and MaxAge is null for a token that stays valid at every age.
type desecToken struct {
	ID             string   `json:"id,omitempty"`
	Name           string   `json:"name"`
	MaxAge         *string  `json:"max_age"`
	AllowedSubnets []string `json:"allowed_subnets,omitempty"`
	Secret         string   `json:"token,omitempty"`
}

// A desecPolicy is deSEC's JSON for a token's policy, which lets the token write the RRset of the
// domain, subname, and type, or forbids it. The default policy has null in all three.
type desecPolicy struct {
	Domain    *string `json:"domain"`
	Subname   *string `json:"subname"`
	Type      *string `json:"type"`
	PermWrite bool    `json:"perm_write"`
}

// request sends the body as JSON and reads a 2xx answer's JSON into the answer. An answer other
// than 2xx and 429 is an error.
func (desecClient desec) request(ctx context.Context, method, path string, body, answer any) error {
	if !strings.HasPrefix(desecClient.apiURL, "https://") {
		return errors.New("The URL of deSEC's API must begin with https://.")
	}
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for {
		request, err := http.NewRequestWithContext(ctx, method, desecClient.apiURL+path, bytes.NewReader(encoded))
		if err != nil {
			return err
		}
		request.Header.Set("Authorization", "Token "+desecClient.token)
		request.Header.Set("Content-Type", "application/json")
		response, err := desecClient.client.Do(request)
		if err != nil {
			return err
		}
		content, err := io.ReadAll(io.LimitReader(response.Body, responseBytes+1))
		response.Body.Close()
		if err != nil {
			return err
		}
		seconds, err := strconv.Atoi(response.Header.Get("Retry-After"))
		switch {
		case response.StatusCode == http.StatusTooManyRequests && err == nil && seconds > 0 && seconds <= 3600:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(seconds) * time.Second):
			}
		case response.StatusCode < 200 || response.StatusCode > 299:
			return fmt.Errorf("deSEC answered %s %s with %s: %.200s", method, path, response.Status, content)
		case len(content) > responseBytes:
			return fmt.Errorf("deSEC answered %s %s with more than %d bytes.", method, path, responseBytes)
		case answer == nil || len(content) == 0:
			return nil
		default:
			return json.Unmarshal(content, answer)
		}
	}
}

func (desecClient desec) zones(ctx context.Context) ([]string, error) {
	var domains []struct {
		Name string `json:"name"`
	}
	err := desecClient.request(ctx, http.MethodGet, "/domains/", nil, &domains)
	names := make([]string, len(domains))
	for index, domain := range domains {
		names[index] = domain.Name
	}
	return names, err
}

// zoneOf returns the longest of the zones that holds the name, and the name's part before that zone,
// which is empty for the zone's own name.
func zoneOf(zones []string, name string) (zone, subname string, found bool) {
	for _, candidate := range zones {
		if len(candidate) > len(zone) && (name == candidate || strings.HasSuffix(name, "."+candidate)) {
			zone, found = candidate, true
		}
	}
	return zone, strings.TrimSuffix(strings.TrimSuffix(name, zone), "."), found
}

func (desecClient desec) rrsets(ctx context.Context, zone string) ([]desecRRset, error) {
	var held []desecRRset
	return held, desecClient.request(ctx, http.MethodGet, "/domains/"+zone+"/rrsets/", nil, &held)
}

// write creates, replaces, or deletes each of the RRsets in the zone, all of them or none.
func (desecClient desec) write(ctx context.Context, zone string, rrsets []desecRRset) error {
	return desecClient.request(ctx, http.MethodPatch, "/domains/"+zone+"/rrsets/", rrsets, nil)
}

func (desecClient desec) tokens(ctx context.Context) ([]desecToken, error) {
	var held []desecToken
	return held, desecClient.request(ctx, http.MethodGet, "/auth/tokens/", nil, &held)
}

func (desecClient desec) policies(ctx context.Context, id string) ([]desecPolicy, error) {
	var held []desecPolicy
	return held, desecClient.request(ctx, http.MethodGet, "/auth/tokens/"+id+"/policies/rrsets/", nil, &held)
}

// deleteToken deletes the token with the ID, and succeeds where deSEC lacks such a token. The
// request has 90 seconds of its own, which outlast a wait of deSEC's one-minute rate limit, so a
// signal that ends the command's other requests leaves the deletion running.
func (desecClient desec) deleteToken(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return desecClient.request(ctx, http.MethodDelete, "/auth/tokens/"+id+"/", nil, nil)
}

// createToken creates the token and gives it a default policy that forbids every write, and then
// one policy for each permitted RRset, which names a zone, a subname, and a type. deSEC lets a
// token without policies write every RRset, so a token whose policies fail is deleted.
func (desecClient desec) createToken(ctx context.Context, token desecToken, permitted [][3]string) (desecToken, error) {
	var created desecToken
	if err := desecClient.request(ctx, http.MethodPost, "/auth/tokens/", token, &created); err != nil {
		return created, err
	}
	policies := []desecPolicy{{}}
	for _, rrset := range permitted {
		policies = append(policies, desecPolicy{&rrset[0], &rrset[1], &rrset[2], true})
	}
	for _, policy := range policies {
		if err := desecClient.request(ctx, http.MethodPost, "/auth/tokens/"+created.ID+"/policies/rrsets/", policy, nil); err != nil {
			return created, errors.Join(err, desecClient.deleteToken(created.ID))
		}
	}
	return created, nil
}

// txtRecord returns the text as a TXT record in presentation format, in quoted strings of at most
// 255 bytes, which is the longest string that a TXT record holds (RFC 1035 section 3.3.14).
func txtRecord(text string) string {
	var quoted []string
	for first := true; first || text != ""; first = false {
		length := min(len(text), 255)
		quoted = append(quoted, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text[:length])+`"`)
		text = text[length:]
	}
	return strings.Join(quoted, " ")
}

// txtContent returns the text that a TXT record in presentation format holds: the bytes of its
// quoted strings in a row, with each escape of RFC 1035 section 5.1 read as the byte that it states.
func txtContent(record string) string {
	var content strings.Builder
	quoted := false
	for index := 0; index < len(record); index++ {
		switch character := record[index]; {
		case character == '"':
			quoted = !quoted
		case character == '\\' && index+1 < len(record):
			if decimal, err := strconv.ParseUint(record[index+1:min(index+4, len(record))], 10, 8); err == nil && index+3 < len(record) {
				content.WriteByte(byte(decimal))
				index += 3
			} else {
				index++
				content.WriteByte(record[index])
			}
		case quoted:
			content.WriteByte(character)
		}
	}
	return content.String()
}
