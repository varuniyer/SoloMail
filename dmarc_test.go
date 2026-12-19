package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/publicsuffix"
)

// dmarcLookupOf returns a dmarcLookup that reads the resolver's TXT records and appends each name that it looks up to the names.
func dmarcLookupOf(resolver fakeResolver, names *[]string) *dmarcLookup {
	return &dmarcLookup{func(name string) ([]string, error) {
		*names = append(*names, name)
		return resolver.LookupTXT(context.Background(), name)
	}, map[string]dmarcAnswer{}}
}

func TestDMARCTreeWalkMakesTheLookupsOfRFC9989(t *testing.T) {
	var names []string
	lookup := dmarcLookupOf(fakeResolver{}, &names)
	if organizational, temporary := lookup.organizationalDomain(lowerCaseDomain("A.b.c.d.e.f.g.h.i.j.mail.example.com.")); organizational != "a.b.c.d.e.f.g.h.i.j.mail.example.com" || temporary {
		t.Errorf("the domain without a record has the Organizational Domain %s, %t", organizational, temporary)
	}
	expected := []string{"_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com", "_dmarc.g.h.i.j.mail.example.com", "_dmarc.h.i.j.mail.example.com", "_dmarc.i.j.mail.example.com",
		"_dmarc.j.mail.example.com", "_dmarc.mail.example.com", "_dmarc.example.com", "_dmarc.com"}
	if !slices.Equal(names, expected) {
		t.Errorf("the walk looked up %v", names)
	}
	lookup.aligned("b.c.d.e.f.g.h.i.j.mail.example.com", "a.b.c.d.e.f.g.h.i.j.mail.example.com", false)
	lookup.policyRecord("a.b.c.d.e.f.g.h.i.j.mail.example.com")
	if !slices.Equal(names, expected) {
		t.Errorf("the walks of one message looked up %v", names)
	}
}

func TestOrganizationalDomainByTreeWalkAndByPublicSuffixList(t *testing.T) {
	for _, checked := range []struct {
		name       string
		records    map[string][]string
		domain     string
		treeWalk   string
		publicList string
	}{
		{"the first example of RFC 9989 section 4.10.2", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none"}, "_dmarc.example.com": {"v=DMARC1; p=none"}},
			"a.mail.example.com", "example.com", "example.com"},
		{"its second example", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none; psd=n"}, "_dmarc.example.com": {"v=DMARC1; p=none"}},
			"a.mail.example.com", "mail.example.com", "example.com"},
		{"its third example", map[string][]string{"_dmarc.com": {"v=DMARC1; p=none; psd=y"}},
			"a.mail.example.com", "example.com", "example.com"},
		{"a public suffix domain itself", map[string][]string{"_dmarc.com": {"v=DMARC1; p=none; psd=y"}},
			"com", "com", "com"},
		{"a record at the queried domain alone", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
			"example.com", "example.com", "example.com"},
		{"a subdomain of that domain", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
			"mail.example.com", "example.com", "example.com"},
		{"a record at a subdomain alone", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=reject"}},
			"mail.example.com", "mail.example.com", "example.com"},
		{"a domain without any record", nil,
			"mail.example.com", "mail.example.com", "example.com"},
		{"a suffix of two labels that marks itself", map[string][]string{"_dmarc.example.co.uk": {"v=DMARC1; p=reject"}, "_dmarc.co.uk": {"v=DMARC1; p=none; psd=y"}},
			"mail.example.co.uk", "example.co.uk", "example.co.uk"},
		{"a suffix of two labels with an unmarked record", map[string][]string{"_dmarc.example.co.uk": {"v=DMARC1; p=reject"}, "_dmarc.co.uk": {"v=DMARC1; p=none"}},
			"mail.example.co.uk", "co.uk", "example.co.uk"},
		{"a suffix of two labels without a record", map[string][]string{"_dmarc.example.co.uk": {"v=DMARC1; p=reject"}},
			"mail.example.co.uk", "example.co.uk", "example.co.uk"},
		{"two records under one name", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none; psd=n", "v=DMARC1; p=none"}, "_dmarc.example.com": {"v=DMARC1; p=none"}},
			"mail.example.com", "example.com", "example.com"},
		{"a record of another kind beside the policy record", map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none; psd=n", "v=spf1 -all", "p=none; v=DMARC1"}},
			"a.mail.example.com", "mail.example.com", "example.com"},
		{"reject.example of TestDMARCDecidesWhatHappensToAMessage", map[string][]string{"_dmarc.reject.example": {"v=DMARC1; p=reject"}},
			"mail.reject.example", "reject.example", "reject.example"},
		{"subdomains.example of that test", map[string][]string{"_dmarc.subdomains.example": {"v=DMARC1; p=none; sp=reject"}},
			"sub.subdomains.example", "subdomains.example", "subdomains.example"},
	} {
		var names []string
		if organizational, temporary := dmarcLookupOf(fakeResolver{records: checked.records}, &names).organizationalDomain(checked.domain); organizational != checked.treeWalk || temporary {
			t.Errorf("%s: the tree walk returned %s, %t", checked.name, organizational, temporary)
		}
		if organizational, err := publicsuffix.EffectiveTLDPlusOne(checked.domain); organizational != checked.publicList && !(err != nil && checked.publicList == checked.domain) {
			t.Errorf("%s: the public suffix list returned %s, %v", checked.name, organizational, err)
		}
	}
}

func TestDMARCPolicyRecord(t *testing.T) {
	resolver := fakeResolver{
		records: map[string][]string{
			"_dmarc.own.example":           {"v=DMARC1; p=quarantine; sp=reject; adkim=s"},
			"_dmarc.testing.example":       {"v = DMARC1 ; p = reject ; sp = quarantine ; t = y ; aspf = s"},
			"_dmarc.reported.example":      {"v=DMARC1; p=unknown; sp=reject; rua=mailto:reports@example.org"},
			"_dmarc.unreported.example":    {"v=DMARC1; sp=reject"},
			"_dmarc.subdomain.example":     {"v=DMARC1; p=reject; sp=other"},
			"_dmarc.twice.example":         {"v=DMARC1; p=reject", "v=DMARC1; p=none"},
			"_dmarc.lower.example":         {"v=dmarc1; p=reject"},
			"_dmarc.later.example":         {"p=reject; v=DMARC1"},
			"_dmarc.suffix.example":        {"v=DMARC1; p=reject; psd=y"},
			"_dmarc.listed.suffix.example": {"v=DMARC1; p=none"},
		},
		failing: map[string]bool{"_dmarc.failing.example": true, "_dmarc.above.example": true},
	}
	for _, checked := range []struct {
		from      string
		record    dmarcRecord
		published bool
		temporary bool
	}{
		{"own.example", dmarcRecord{usable: true, policy: "quarantine", subdomainPolicy: "reject", strictDKIM: true, psd: "u"}, true, false},
		{"mail.own.example", dmarcRecord{usable: true, policy: "reject", subdomainPolicy: "reject", strictDKIM: true, psd: "u"}, true, false},
		{"testing.example", dmarcRecord{usable: true, policy: "quarantine", subdomainPolicy: "none", strictSPF: true, psd: "u"}, true, false},
		{"reported.example", dmarcRecord{usable: true, policy: "none", subdomainPolicy: "none", psd: "u"}, true, false},
		{"unreported.example", dmarcRecord{policy: "none", subdomainPolicy: "none", psd: "u"}, true, false},
		{"subdomain.example", dmarcRecord{policy: "none", subdomainPolicy: "none", psd: "u"}, true, false},
		{"twice.example", dmarcRecord{}, false, false},
		{"lower.example", dmarcRecord{}, false, false},
		{"later.example", dmarcRecord{}, false, false},
		{"unpublished.example", dmarcRecord{}, false, false},
		{"suffix.example", dmarcRecord{usable: true, policy: "reject", subdomainPolicy: "reject", psd: "y"}, true, false},
		{"unlisted.suffix.example", dmarcRecord{usable: true, policy: "reject", subdomainPolicy: "reject", psd: "y"}, true, false},
		{"mail.unlisted.suffix.example", dmarcRecord{usable: true, policy: "reject", subdomainPolicy: "reject", psd: "y"}, true, false},
		{"mail.listed.suffix.example", dmarcRecord{usable: true, policy: "none", subdomainPolicy: "none", psd: "u"}, true, false},
		{"failing.example", dmarcRecord{}, false, true},
		{"mail.failing.example", dmarcRecord{}, false, true},
		{"mail.above.example", dmarcRecord{}, false, true},
	} {
		var names []string
		if record, published, temporary := dmarcLookupOf(resolver, &names).policyRecord(checked.from); record != checked.record || published != checked.published || temporary != checked.temporary {
			t.Errorf("%s has the record %+v, %t, %t", checked.from, record, published, temporary)
		}
	}
}

func TestDMARCAlignment(t *testing.T) {
	resolver := fakeResolver{
		records: map[string][]string{
			"_dmarc.example.com":     {"v=DMARC1; p=reject"},
			"_dmarc.own.example.com": {"v=DMARC1; p=reject; psd=n"},
			"_dmarc.suffix.example":  {"v=DMARC1; p=reject; psd=y"},
		},
		failing: map[string]bool{"_dmarc.mail.failing.example.net": true},
	}
	for _, checked := range []struct {
		authenticated, from string
		strict              bool
		aligned, temporary  bool
	}{
		{"example.com", "example.com", true, true, false},
		{"mail.example.com", "example.com", true, false, false},
		{"mail.example.com", "example.com", false, true, false},
		{"example.com", "mail.example.com", false, true, false},
		{"a.example.com", "b.example.com", false, true, false},
		{"own.example.com", "example.com", false, false, false},
		{"mail.own.example.com", "own.example.com", false, true, false},
		{"example.com", "own.example.com", false, false, false},
		{"notexample.com", "example.com", false, false, false},
		{"example.net", "example.com", false, false, false},
		{"com", "example.com", false, false, false},
		{"a.suffix.example", "b.suffix.example", false, false, false},
		{"mail.a.suffix.example", "a.suffix.example", false, true, false},
		{"unpublished.example", "mail.unpublished.example", false, false, false},
		{"mail.failing.example.net", "failing.example.net", false, false, true},
	} {
		var names []string
		if aligned, temporary := dmarcLookupOf(resolver, &names).aligned(checked.authenticated, checked.from, checked.strict); aligned != checked.aligned || temporary != checked.temporary {
			t.Errorf("%s for %s (strict %t) is aligned %t, %t after the lookups %s", checked.authenticated, checked.from, checked.strict, aligned, temporary, strings.Join(names, " "))
		}
	}
}
