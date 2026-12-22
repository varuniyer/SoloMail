package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A fakeToken is a token of a fake deSEC account with its policies. manages tells whether the
// token may manage tokens, as the token that a person creates in deSEC's web interface for
// solomail does.
type fakeToken struct {
	desecToken
	created  time.Time
	manages  bool
	policies []desecPolicy
}

// A fakeDesec answers solomail's requests to deSEC's API for one account by deSEC's rules. now
// ages the tokens, throttled counts the coming 429 answers, before runs ahead of each request,
// changes lists each changing request with its token's name, and removed holds the deleted tokens.
type fakeDesec struct {
	stateMutex    sync.Mutex
	tokens        []*fakeToken
	zones         map[string][]desecRRset
	now           func() time.Time
	throttled     int
	before        func(*http.Request)
	changes       []string
	removed       []*fakeToken
	tokensCreated int
}

// minimumTTL is the minimum_ttl of each zone. The fake holds the number itself, so a test fails
// when solomail writes an RRset with a TTL below it.
const minimumTTL = 3600

// everyAddress is the allowed_subnets of a token that deSEC admits from each client address.
var everyAddress = []string{"0.0.0.0/0", "::/0"}

// durationSyntax matches the durations that deSEC reads for max_age, "[DD] [[HH:]MM:]ss[.uuuuuu]".
var durationSyntax = regexp.MustCompile(`^(?:(\d+) )?(?:(?:(\d+):)?(\d+):)?(\d+)(?:\.\d{1,6})?$`)

func (fakeService *fakeDesec) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if fakeService.before != nil {
		fakeService.before(request)
	}
	fakeService.stateMutex.Lock()
	defer fakeService.stateMutex.Unlock()
	answer := func(status int, value any) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		if value != nil {
			json.NewEncoder(writer).Encode(value)
		}
	}
	refuse := func(status int, detail string) {
		answer(status, map[string]string{"detail": detail})
	}
	if fakeService.throttled > 0 {
		fakeService.throttled--
		writer.Header().Set("Retry-After", "1")
		refuse(http.StatusTooManyRequests, "Request was throttled. Expected available in 1 second.")
		return
	}

	// deSEC answers 401 to an unknown secret, to a token past its max_age, and to a client outside
	// the token's allowed_subnets alike.
	secret, _ := strings.CutPrefix(request.Header.Get("Authorization"), "Token ")
	place := slices.IndexFunc(fakeService.tokens, func(token *fakeToken) bool { return token.Secret == secret })
	if place < 0 {
		refuse(http.StatusUnauthorized, "Invalid token.")
		return
	}
	token := fakeService.tokens[place]
	host, _, _ := net.SplitHostPort(request.RemoteAddr)
	client := netip.MustParseAddr(host).Unmap()
	admitted := slices.ContainsFunc(token.AllowedSubnets, func(subnet string) bool { return netip.MustParsePrefix(subnet).Contains(client) })
	maxAgeSeconds := 0
	if token.MaxAge != nil {
		for index, count := range durationSyntax.FindStringSubmatch(*token.MaxAge)[1:] {
			number, _ := strconv.Atoi(count)
			maxAgeSeconds += number * []int{86400, 3600, 60, 1}[index]
		}
	}
	if !admitted || token.MaxAge != nil && !fakeService.now().Before(token.created.Add(time.Duration(maxAgeSeconds)*time.Second)) {
		refuse(http.StatusUnauthorized, "Invalid token.")
		return
	}

	segments := strings.Split(strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/v1/"), "/"), "/")
	changed := func() {
		fakeService.changes = append(fakeService.changes, request.Method+" "+request.URL.Path+" under "+token.Name)
	}
	switch {
	case segments[0] == "auth" && !token.manages:
		refuse(http.StatusForbidden, "You do not have permission to perform this action.")
	case len(segments) == 2 && segments[0] == "auth" && request.Method == http.MethodGet:
		listed := make([]desecToken, len(fakeService.tokens))
		for index, held := range fakeService.tokens {
			listed[index] = held.desecToken
			listed[index].Secret = ""
		}
		answer(http.StatusOK, listed)
	case len(segments) == 2 && segments[0] == "auth" && request.Method == http.MethodPost:
		added := fakeToken{desecToken: desecToken{AllowedSubnets: slices.Clone(everyAddress)}, created: fakeService.now()}
		// The members are raw so that a null allowed_subnets, which deSEC refuses, differs from a missing one.
		var members map[string]json.RawMessage
		if json.NewDecoder(request.Body).Decode(&members) != nil {
			refuse(http.StatusBadRequest, "JSON parse error")
			return
		}
		valid := json.Unmarshal(members["name"], &added.Name) == nil && len(added.Name) <= 178
		if raw, given := members["max_age"]; given {
			valid = valid && json.Unmarshal(raw, &added.MaxAge) == nil && (added.MaxAge == nil || durationSyntax.MatchString(*added.MaxAge))
		}
		if raw, given := members["allowed_subnets"]; given {
			valid = valid && string(raw) != "null" && json.Unmarshal(raw, &added.AllowedSubnets) == nil
			for index, subnet := range added.AllowedSubnets {
				if address, err := netip.ParseAddr(subnet); err == nil {
					subnet = netip.PrefixFrom(address, address.BitLen()).String()
				}
				_, err := netip.ParsePrefix(subnet)
				valid = valid && err == nil
				added.AllowedSubnets[index] = subnet
			}
		}
		if !valid {
			refuse(http.StatusBadRequest, "A field of the token has invalid content.")
			return
		}
		fakeService.tokensCreated++
		added.ID, added.Secret = fmt.Sprintf("token-%d", fakeService.tokensCreated), fmt.Sprintf("secret-of-token-%d", fakeService.tokensCreated)
		fakeService.tokens = append(fakeService.tokens, &added)
		changed()
		answer(http.StatusCreated, added.desecToken)
	case len(segments) == 3 && segments[0] == "auth" && request.Method == http.MethodDelete:
		if place := slices.IndexFunc(fakeService.tokens, func(held *fakeToken) bool { return held.ID == segments[2] }); place >= 0 {
			fakeService.removed = append(fakeService.removed, fakeService.tokens[place])
			fakeService.tokens = slices.Delete(fakeService.tokens, place, place+1)
			changed()
		}
		answer(http.StatusNoContent, nil)
	case len(segments) == 5 && segments[0] == "auth" && segments[3] == "policies":
		place := slices.IndexFunc(fakeService.tokens, func(held *fakeToken) bool { return held.ID == segments[2] })
		if place < 0 {
			refuse(http.StatusNotFound, "Not found.")
			return
		}
		subject := fakeService.tokens[place]
		if request.Method == http.MethodGet {
			answer(http.StatusOK, append([]desecPolicy{}, subject.policies...))
			return
		}
		var policy desecPolicy
		if json.NewDecoder(request.Body).Decode(&policy) != nil {
			refuse(http.StatusBadRequest, "JSON parse error")
			return
		}
		// A policy names a zone of the account or none, and each scope takes one policy.
		scope := func(policy desecPolicy) string {
			encoded, _ := json.Marshal([]*string{policy.Domain, policy.Subname, policy.Type})
			return string(encoded)
		}
		coversZone := policy.Domain == nil
		if !coversZone {
			_, coversZone = fakeService.zones[*policy.Domain]
		}
		repeated := slices.ContainsFunc(subject.policies, func(held desecPolicy) bool { return scope(held) == scope(policy) })
		if request.Method != http.MethodPost || repeated || !coversZone || len(subject.policies) == 0 && scope(policy) != scope(desecPolicy{}) {
			refuse(http.StatusBadRequest, "The policy breaks the rules for a token's policies.")
			return
		}
		subject.policies = append(subject.policies, policy)
		changed()
		answer(http.StatusCreated, policy)
	case len(segments) == 1 && segments[0] == "domains" && request.Method == http.MethodGet:
		listed := []map[string]any{}
		for zone := range fakeService.zones {
			listed = append(listed, map[string]any{"name": zone, "minimum_ttl": minimumTTL})
		}
		answer(http.StatusOK, listed)
	case len(segments) == 3 && segments[0] == "domains" && segments[2] == "rrsets":
		zone := segments[1]
		held, zoneExists := fakeService.zones[zone]
		if !zoneExists {
			refuse(http.StatusNotFound, "Not found.")
			return
		}
		if request.Method == http.MethodGet {
			answer(http.StatusOK, append([]desecRRset{}, held...))
			return
		}
		var writes []desecRRset
		if request.Method != http.MethodPatch || json.NewDecoder(request.Body).Decode(&writes) != nil {
			refuse(http.StatusBadRequest, "A bulk write is a PATCH request with an array of RRsets.")
			return
		}
		// A bulk write changes every RRset or none, so each check runs before the first change.
		for _, write := range writes {
			// Among the token's policies, the one that matches the most of zone, subname, and type
			// decides, in the order of the table in deSEC's documentation of token policies.
			allowed, best := true, -1
			for _, policy := range token.policies {
				score, matches := 0, true
				for index, held := range []*string{policy.Domain, policy.Subname, policy.Type} {
					if held != nil {
						matches = matches && *held == []string{zone, write.Subname, write.Type}[index]
						score += 4 >> index
					}
				}
				if matches && score > best {
					allowed, best = policy.PermWrite, score
				}
			}
			switch {
			case !allowed:
				refuse(http.StatusForbidden, "Insufficient token permissions.")
				return
			case write.Type != strings.ToUpper(write.Type) || write.Type == "" || len(write.Records) > 0 && write.TTL < minimumTTL:
				refuse(http.StatusBadRequest, "An RRset has an invalid type or a TTL below "+strconv.Itoa(minimumTTL)+".")
				return
			}
		}
		for _, write := range writes {
			held = slices.DeleteFunc(held, func(rrset desecRRset) bool { return rrset.Subname == write.Subname && rrset.Type == write.Type })
			if len(write.Records) > 0 {
				held = append(held, write)
			}
		}
		fakeService.zones[zone] = held
		changed()
		answer(http.StatusOK, writes)
	default:
		refuse(http.StatusNotFound, "Not found.")
	}
}
