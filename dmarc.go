package main

import (
	"regexp"
	"slices"
	"strings"
)

// A dmarcRecord holds what solomail reads from a DMARC Policy Record (RFC 9989 section 4.7): the
// policy for its own domain and the one for the domains below it, each "none", "quarantine", or
// "reject", the alignment modes, and the psd tag, "y", "n", or "u". A record without a policy to apply is unusable.
type dmarcRecord struct {
	usable          bool
	policy          string
	subdomainPolicy string
	strictDKIM      bool
	strictSPF       bool
	psd             string
}

// parseDMARC returns the record of a TXT record that begins with the version tag. A record whose
// p or sp tag is invalid asks for "none" where it names a report address and is unusable
// elsewhere (section 4.10.1).
func parseDMARC(text string) (dmarcRecord, bool) {
	version, rest, _ := strings.Cut(text, ";")
	if !regexp.MustCompile(`^v[ \t]*=[ \t]*DMARC1[ \t]*$`).MatchString(version) {
		return dmarcRecord{}, false
	}
	tags := map[string]string{}
	for _, tag := range strings.Split(rest, ";") {
		name, value, _ := strings.Cut(tag, "=")
		tags[strings.Trim(name, " \t")] = strings.Trim(value, " \t")
	}
	record := dmarcRecord{usable: true, policy: tags["p"], subdomainPolicy: tagOr(tags, "sp", tags["p"]), strictDKIM: tags["adkim"] == "s", strictSPF: tags["aspf"] == "s", psd: tagOr(tags, "psd", "u")}
	policies := []string{"none", "quarantine", "reject"}
	if !slices.Contains(policies, record.policy) || !slices.Contains(policies, record.subdomainPolicy) {
		record.usable = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:[^,! \t]+`).MatchString(tags["rua"])
		record.policy, record.subdomainPolicy = "none", "none"
	}
	if tags["t"] == "y" {
		record.policy = policies[max(slices.Index(policies, record.policy)-1, 0)]
		record.subdomainPolicy = policies[max(slices.Index(policies, record.subdomainPolicy)-1, 0)]
	}
	return record, true
}

// A dmarcAnswer is what DNS holds for a domain: its one DMARC Policy Record where published is
// true, or a lookup that failed temporarily.
type dmarcAnswer struct {
	domain    string
	record    dmarcRecord
	published bool
	temporary bool
}

// lowerCaseDomain returns the domain in lower case and without a last dot, the form that a dmarcLookup takes.
func lowerCaseDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

// A dmarcLookup finds the DMARC Policy Records for one message. It keeps each domain's answer,
// because the tree walks of a message's domains share the names above them.
type dmarcLookup struct {
	lookupTXT func(name string) ([]string, error)
	answers   map[string]dmarcAnswer
}

// walk runs the DNS Tree Walk of RFC 9989 section 4.10 from the domain. It returns the answers
// that hold a record, from the longest name to the shortest, and whether a lookup failed temporarily.
func (lookup *dmarcLookup) walk(domain string) ([]dmarcAnswer, bool) {
	var published []dmarcAnswer
	temporary := false
	labels := strings.Split(domain, ".")
	for len(labels) > 0 {
		target := strings.Join(labels, ".")
		answer, known := lookup.answers[target]
		if !known {
			answer.domain = target
			texts, err := lookup.lookupTXT("_dmarc." + target)
			answer.temporary = err != nil && !notFound(err)
			var records []dmarcRecord
			for _, text := range texts {
				if record, versioned := parseDMARC(text); versioned {
					records = append(records, record)
				}
			}
			if len(records) == 1 {
				answer.record, answer.published = records[0], true
			}
			lookup.answers[target] = answer
		}
		temporary = temporary || answer.temporary
		if answer.published {
			published = append(published, answer)
			if answer.record.psd == "y" || answer.record.psd == "n" {
				break
			}
		}
		labels = labels[max(1, len(labels)-7):]
	}
	return published, temporary
}

// organizationalDomain returns the domain's Organizational Domain (section 4.10.2) and whether a
// lookup failed temporarily, which leaves the domain open.
func (lookup *dmarcLookup) organizationalDomain(domain string) (string, bool) {
	published, temporary := lookup.walk(domain)
	if len(published) == 0 {
		return domain, temporary
	}
	highest := published[len(published)-1]
	if highest.record.psd == "y" && highest.domain != domain {
		labels := strings.Split(domain, ".")
		return strings.Join(labels[len(labels)-strings.Count(highest.domain, ".")-2:], "."), temporary
	}
	return highest.domain, temporary
}

// policyRecord returns the record that applies to mail from the domain, with the policy for that
// domain in its policy field (section 4.10.1), or a lookup's temporary failure.
func (lookup *dmarcLookup) policyRecord(from string) (dmarcRecord, bool, bool) {
	organizational, _ := lookup.organizationalDomain(from)
	published, temporary := lookup.walk(from)
	if temporary || len(published) == 0 {
		return dmarcRecord{}, false, temporary
	}
	if published[0].domain == from {
		return published[0].record, true, false
	}
	applying := published[len(published)-1]
	if len(published) > 1 && published[len(published)-2].domain == organizational {
		applying = published[len(published)-2]
	}
	applying.record.policy = applying.record.subdomainPolicy
	return applying.record, true, false
}

// aligned tells whether DMARC counts a check of the authenticated domain for the From domain: the
// two are equal under strict alignment and share an Organizational Domain under relaxed alignment.
// The second result reports a lookup that failed temporarily, which leaves the answer open.
func (lookup *dmarcLookup) aligned(authenticated, from string, strict bool) (bool, bool) {
	if strict || authenticated == from {
		return authenticated == from, false
	}
	organizational, temporary := lookup.organizationalDomain(from)
	if temporary || !strings.HasSuffix("."+authenticated, "."+organizational) {
		return false, temporary
	}
	if ofAuthenticated, temporary := lookup.organizationalDomain(authenticated); temporary || ofAuthenticated != organizational {
		return false, temporary
	}
	return true, false
}
