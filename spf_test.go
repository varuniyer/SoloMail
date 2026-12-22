package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"blitiri.com.ar/go/spf"
)

// A zoneRecord is one record of a test suite's zone: its type, its text, and the preference of an
// MX record. The type "TIMEOUT" makes a lookup fail that has found no record before it, and the
// type "CNAMELOOP" makes every lookup fail.
type zoneRecord struct {
	Type       string
	Text       string
	Preference uint16
}

// A zoneResolver answers lookups of every type from a test suite's zone, which fakeResolver's
// TXT records and addresses leave out. It holds each name in lower case and without a last dot.
type zoneResolver map[string][]zoneRecord

// records returns the texts of the name's records of the types, after any CNAME record of the
// name. A name without such a record gets the error that DNS reports for one.
func (zone zoneResolver) records(name string, types ...string) ([]zoneRecord, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	var found []zoneRecord
	for _, record := range zone[name] {
		switch {
		case record.Type == "CNAME":
			return zone.records(record.Text, types...)
		case record.Type == "TIMEOUT" && len(found) == 0:
			return nil, &net.DNSError{Name: name, IsTimeout: true}
		case record.Type == "CNAMELOOP":
			return nil, &net.DNSError{Name: name}
		case slices.Contains(types, record.Type):
			found = append(found, record)
		}
	}
	if len(found) == 0 {
		return nil, &net.DNSError{Name: name, IsNotFound: true}
	}
	return found, nil
}

func (zone zoneResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	records, err := zone.records(name, "TXT")
	var texts []string
	for _, record := range records {
		texts = append(texts, record.Text)
	}
	return texts, err
}

func (zone zoneResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	records, err := zone.records(name, "MX")
	var exchanges []*net.MX
	for _, record := range records {
		exchanges = append(exchanges, &net.MX{Host: record.Text, Pref: record.Preference})
	}
	return exchanges, err
}

func (zone zoneResolver) LookupIPAddr(_ context.Context, name string) ([]net.IPAddr, error) {
	records, err := zone.records(name, "A", "AAAA")
	var addresses []net.IPAddr
	for _, record := range records {
		addresses = append(addresses, net.IPAddr{IP: net.ParseIP(record.Text)})
	}
	return addresses, err
}

// LookupAddr finds the PTR records under the address's name in in-addr.arpa or ip6.arpa.
func (zone zoneResolver) LookupAddr(_ context.Context, address string) ([]string, error) {
	parsed := netip.MustParseAddr(address)
	labels := strings.Split(parsed.String(), ".")
	suffix := "in-addr.arpa"
	if parsed.Is6() {
		labels, suffix = strings.Split(fmt.Sprintf("%x", parsed.As16()), ""), "ip6.arpa"
	}
	slices.Reverse(labels)
	records, err := zone.records(strings.Join(labels, ".")+"."+suffix, "PTR")
	var names []string
	for _, record := range records {
		names = append(names, record.Text+".")
	}
	return names, err
}

// checkSender runs checkSPF for a sender, whose domain is the HELO name where it has no "@".
func checkSender(zone zoneResolver, peer net.IP, helo, sender string) string {
	localPart, domain, found := strings.Cut(sender, "@")
	if !found {
		localPart, domain = "", helo
	}
	return checkSPF(context.Background(), zone, peer, helo, localPart, domain)
}

func TestSPFSuiteOfRFC7208(t *testing.T) {
	encoded, err := os.ReadFile("testdata/rfc7208-tests.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []struct {
		Description string
		Tests       map[string]struct {
			Helo, Host, MailFrom string
			Results              []string
		}
		Zone zoneResolver
	}
	if err := json.Unmarshal(encoded, &suites); err != nil {
		t.Fatal(err)
	}
	for _, suite := range suites {
		for name, test := range suite.Tests {
			result := checkSender(suite.Zone, net.ParseIP(test.Host), test.Helo, test.MailFrom)
			if !slices.Contains(test.Results, result) {
				t.Errorf("%s, %s: checkSPF returned %s in place of %v", suite.Description, name, result, test.Results)
			}
			if other, _ := spf.CheckHostWithSender(net.ParseIP(test.Host), test.Helo, test.MailFrom, spf.WithResolver(suite.Zone)); string(other) != result && slices.Contains(test.Results, string(other)) {
				t.Errorf("%s, %s: checkSPF returned %s and blitiri.com.ar/go/spf %s, and the suite expects %v", suite.Description, name, result, other, test.Results)
			}
		}
	}
}

// randomChoice returns one of the choices, each with the same probability.
func randomChoice[choice any](randomSource *rand.Rand, choices ...choice) choice {
	return choices[randomSource.IntN(len(choices))]
}

func TestSPFAgreesWithAnotherImplementationOnGeneratedRecords(t *testing.T) {
	randomSource := rand.New(rand.NewPCG(1, 2))

	name := func() string { return "d" + strconv.Itoa(randomSource.IntN(8)) + ".example" }
	ipv4Address := func() string { return "192.0.2." + strconv.Itoa(randomSource.IntN(4)) }
	ipv6Address := func() string { return "2001:db8::" + strconv.Itoa(randomSource.IntN(4)) }
	results := map[string]int{}
	for range 20000 {
		zone := zoneResolver{}
		for index := range 6 {
			domain := "d" + strconv.Itoa(index) + ".example"
			record := "v=spf1"
			for range randomSource.IntN(5) {
				record += " " + randomChoice(randomSource, "", "", "+", "-", "~", "?") + randomChoice(randomSource,
					"all", "a", "mx", "a:"+name(), "mx:"+name(), "a/"+strconv.Itoa(24+randomSource.IntN(9)), "a:"+name()+"//"+strconv.Itoa(120+randomSource.IntN(9)),
					"ip4:"+ipv4Address()+randomChoice(randomSource, "", "/30", "/31"), "ip6:"+ipv6Address()+randomChoice(randomSource, "", "/126", "/127"), "include:"+name(), "exists:"+name(), "exists:%{ir}.%{v}.%{l}.%{o}."+name())
			}
			record += randomChoice(randomSource, "", "", " redirect="+name(), " unknown=%{d}")
			for range randomSource.IntN(3) {
				zone[domain] = append(zone[domain], randomChoice(randomSource, zoneRecord{Type: "A", Text: ipv4Address()}, zoneRecord{Type: "AAAA", Text: ipv6Address()}))
			}
			if randomSource.IntN(3) == 0 {
				zone[domain] = append(zone[domain], zoneRecord{Type: "MX", Text: name()})
			}
			if randomSource.IntN(8) > 0 {
				zone[domain] = append(zone[domain], zoneRecord{Type: "TXT", Text: record})
			}
			if randomSource.IntN(20) == 0 {
				zone[domain] = []zoneRecord{{Type: "TIMEOUT"}}
			}
		}
		peer := net.ParseIP(randomChoice(randomSource, ipv4Address(), "::ffff:"+ipv4Address(), ipv6Address()))
		sender := "someone@d0.example"
		result := checkSender(zone, peer, "d1.example", sender)
		results[result]++
		if other, _ := spf.CheckHostWithSender(peer, "d1.example", sender, spf.WithResolver(zone)); string(other) != result {
			t.Errorf("checkSPF returned %s and blitiri.com.ar/go/spf %s for %s in the zone %+v", result, other, peer, zone)
		}
	}
	t.Logf("the generated records had the results %v", results)
}

func TestSPFMacroSplitsAtItsOwnDelimitersAlone(t *testing.T) {
	zone := zoneResolver{
		"example.org":                {{Type: "TXT", Text: "v=spf1 exists:%{l+-/}.%{d}.test -all"}},
		"a.b.c,d.e.example.org.test": {{Type: "A", Text: "192.0.2.1"}},
	}
	if result := checkSender(zone, net.ParseIP("192.0.2.9"), "client.example", "a+b-c,d/e@example.org"); result != "pass" {
		t.Errorf("checkSPF returned %s in place of pass", result)
	}
}
