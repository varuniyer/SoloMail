package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A resolver answers the DNS lookups of solomail's checks, as *net.Resolver does.
type resolver interface {
	LookupTXT(lookups context.Context, name string) ([]string, error)
	LookupMX(lookups context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(lookups context.Context, name string) ([]net.IPAddr, error)
	LookupAddr(lookups context.Context, address string) ([]string, error)
}

// notFound tells whether the error of a lookup reports an empty answer or a name that DNS lacks.
func notFound(err error) bool {
	var failure *net.DNSError
	return errors.As(err, &failure) && failure.IsNotFound
}

// An spfCheck is one run of RFC 7208's check_host for a peer's address, a HELO name, and a
// sender's local part and domain. Its queryingTerms count the terms that query DNS, and its voids
// count the lookups that came back empty, both of which section 4.6.4 limits.
type spfCheck struct {
	lookups       context.Context
	resolver      resolver
	peer          netip.Addr
	helo          string
	localPart     string
	senderDomain  string
	queryingTerms int
	voids         int
}

// checkSPF returns the SPF result for the peer's address and the sender's local part and domain:
// "none", "neutral", "pass", "fail", "softfail", "temperror", or "permerror". The postmaster stands
// for an empty local part, and the caller passes the HELO name as the domain of an empty sender (section 4.3).
func checkSPF(lookups context.Context, resolver resolver, peer net.IP, helo, localPart, senderDomain string) string {
	check := &spfCheck{lookups: lookups, resolver: resolver, helo: helo, localPart: localPart, senderDomain: senderDomain}
	check.peer, _ = netip.AddrFromSlice(peer)
	check.peer = check.peer.Unmap()
	if localPart == "" {
		check.localPart = "postmaster"
	}
	return check.checkHost(senderDomain)
}

// macroExpand and macroString are the patterns of a macro in braces and of a macro-string (section 7.1).
const (
	macroExpand = `%\{[slodiphv](?:[0-9]*[1-9][0-9]*)?r?[-.+,/_=]*\}`
	macroString = `(?:[!-$&-~]|%[%_-]|` + macroExpand + `)*`
)

var (
	// spfDirective matches a mechanism with its qualifier, its colon and argument, and its prefix lengths with their slashes.
	spfDirective = regexp.MustCompile(`^([-+~?]?)([A-Za-z][A-Za-z0-9._-]*)(:.*?)?(/[0-9]+)?(//[0-9]+)?$`)
	spfModifier  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._-]*)=(.*)$`)
	// spfDomainSpec matches a domain-spec, which ends with a macro or with a top label that holds a letter or a hyphen.
	spfDomainSpec = regexp.MustCompile(`(?i)^` + macroString + `(?:\.(?:[a-z0-9]+-[a-z0-9-]*[a-z0-9]|[a-z0-9]*[a-z][a-z0-9]*)\.?|` + macroExpand + `)$`)
	spfMacro      = regexp.MustCompile(`(?i)%(?:[%_-]|\{([slodiphv])([0-9]*)(r?)([-.+,/_=]*)\})`)
)

// An spfTerm is a mechanism or the redirect modifier of a record: the result of its qualifier, its
// name in lower case, its domain-spec, the network of ip4 and ip6, and the prefix lengths of a and mx.
type spfTerm struct {
	result          string
	mechanism       string
	domainSpec      string
	network         netip.Prefix
	slashBits       int
	doubleSlashBits int
}

// parseSPF returns the terms of the record after "v=spf1" in the order of their evaluation, which
// puts the redirect modifier last, and false for a record with a syntax error (section 4.6).
func parseSPF(record string) ([]spfTerm, bool) {
	var terms, redirect []spfTerm
	explained := false
	for _, text := range strings.Split(record, " ")[1:] {
		if text == "" {
			continue
		}
		if modifier := spfModifier.FindStringSubmatch(text); modifier != nil {
			name := strings.ToLower(modifier[1])
			switch {
			case name != "redirect" && name != "exp":
				if !regexp.MustCompile(`(?i)^` + macroString + `$`).MatchString(modifier[2]) {
					return nil, false
				}
			case !spfDomainSpec.MatchString(modifier[2]) || name == "redirect" && redirect != nil || name == "exp" && explained:
				return nil, false
			case name == "redirect":
				redirect = []spfTerm{{mechanism: "redirect", domainSpec: modifier[2]}}
			default:
				explained = true
			}
			continue
		}
		directive := spfDirective.FindStringSubmatch(text)
		if directive == nil {
			return nil, false
		}
		// bits returns the prefix length after the slashes, which is the limit where the term leaves it out.
		bits := func(length string, slashes, limit int) (int, bool) {
			if length == "" {
				return limit, true
			}
			number, err := strconv.Atoi(length[slashes:])
			return number, err == nil && number <= limit && strconv.Itoa(number) == length[slashes:]
		}
		term := spfTerm{result: map[string]string{"": "pass", "+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[directive[1]], mechanism: strings.ToLower(directive[2]), domainSpec: "%{d}"}
		argued, hasSlashBits, hasDoubleSlashBits := directive[3] != "", directive[4] != "", directive[5] != ""
		// The one prefix length of ip6 stands where a and mx have their IPv4 length.
		family, limit := netip.Addr.Is4, 32
		if term.mechanism == "ip6" {
			family, limit = netip.Addr.Is6, 128
		}
		var validSlashBits, validDoubleSlashBits bool
		term.slashBits, validSlashBits = bits(directive[4], 1, limit)
		term.doubleSlashBits, validDoubleSlashBits = bits(directive[5], 2, 128)
		if argued && strings.HasPrefix(term.mechanism, "ip") {
			address, err := netip.ParseAddr(directive[3][1:])
			if err != nil || !family(address) || !validSlashBits || hasDoubleSlashBits || address.Zone() != "" {
				return nil, false
			}
			term.network = netip.PrefixFrom(address, term.slashBits).Masked()
		} else if argued {
			term.domainSpec = directive[3][1:]
		}
		switch term.mechanism {
		case "all":
			if argued || hasSlashBits || hasDoubleSlashBits {
				return nil, false
			}
		case "include", "exists":
			if !argued || hasSlashBits || hasDoubleSlashBits || !spfDomainSpec.MatchString(term.domainSpec) {
				return nil, false
			}
		case "ptr":
			if hasSlashBits || hasDoubleSlashBits || !spfDomainSpec.MatchString(term.domainSpec) {
				return nil, false
			}
		case "a", "mx":
			if !validSlashBits || !validDoubleSlashBits || !spfDomainSpec.MatchString(term.domainSpec) {
				return nil, false
			}
		case "ip4", "ip6":
			if !argued {
				return nil, false
			}
		default:
			return nil, false
		}
		terms = append(terms, term)
	}
	return append(terms, redirect...), true
}

// validatedNames returns those of the first ten names of the peer's address in DNS that have the
// address in turn (section 5.5), without their last dot.
func (check *spfCheck) validatedNames() []string {
	names, _ := check.resolver.LookupAddr(check.lookups, check.peer.String())
	var validated []string
	for _, name := range names[:min(len(names), 10)] {
		addresses, _ := check.resolver.LookupIPAddr(check.lookups, name)
		if check.among(addresses, 32, 128) {
			validated = append(validated, strings.TrimSuffix(name, "."))
		}
	}
	return validated
}

// among tells whether one of the addresses shares the peer's address family and its first bits,
// ipv4PrefixBits of them for IPv4 and ipv6PrefixBits for IPv6.
func (check *spfCheck) among(addresses []net.IPAddr, ipv4PrefixBits, ipv6PrefixBits int) bool {
	return slices.ContainsFunc(addresses, func(candidate net.IPAddr) bool {
		address, _ := netip.AddrFromSlice(candidate.IP)
		address = address.Unmap()
		bits := ipv6PrefixBits
		if address.Is4() {
			bits = ipv4PrefixBits
		}
		return address.Is4() == check.peer.Is4() && netip.PrefixFrom(address, bits).Masked().Contains(check.peer)
	})
}

// expand returns the domain-spec with each macro replaced for the domain that the check has
// reached (section 7.3), and without the labels at its left that make it longer than 253 characters.
func (check *spfCheck) expand(domainSpec, domain string) string {
	expanded := spfMacro.ReplaceAllStringFunc(domainSpec, func(macro string) string {
		parts := spfMacro.FindStringSubmatch(macro)
		var value string
		switch strings.ToLower(parts[1]) {
		case "":
			return map[string]string{"%%": "%", "%_": " ", "%-": "%20"}[macro]
		case "s":
			value = check.localPart + "@" + check.senderDomain
		case "l":
			value = check.localPart
		case "o":
			value = check.senderDomain
		case "d":
			value = domain
		case "i":
			value = check.peer.String()
			if check.peer.Is6() {
				value = strings.Join(strings.Split(fmt.Sprintf("%x", check.peer.As16()), ""), ".")
			}
		case "p":
			// The domain itself comes first among the validated names, then a name under it, then any name (section 7.3).
			value = "unknown"
			names := check.validatedNames()
			for _, suffix := range []string{"", "." + domain} {
				if index := slices.IndexFunc(names, func(name string) bool { return strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix)) }); index >= 0 {
					value = names[index]
				}
			}
			if index := slices.IndexFunc(names, func(name string) bool { return strings.EqualFold(name, domain) }); index >= 0 {
				value = names[index]
			}
		case "h":
			value = check.helo
		case "v":
			value = "in-addr"
			if check.peer.Is6() {
				value = "ip6"
			}
		}
		delimiters := parts[4]
		if delimiters == "" {
			delimiters = "."
		}
		labels := regexp.MustCompile("["+strings.ReplaceAll(regexp.QuoteMeta(delimiters), "-", `\-`)+"]").Split(value, -1)
		if parts[3] != "" {
			slices.Reverse(labels)
		}
		if kept, err := strconv.Atoi(parts[2]); err == nil && kept < len(labels) {
			labels = labels[len(labels)-kept:]
		}
		value = strings.Join(labels, ".")
		if parts[1] == strings.ToUpper(parts[1]) {
			value = strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
		}
		return value
	})
	for len(expanded) > 253 && strings.Contains(expanded, ".") {
		_, expanded, _ = strings.Cut(expanded, ".")
	}
	return expanded
}

// checkHost returns the SPF result of the check's peer and sender under the domain's record.
func (check *spfCheck) checkHost(domain string) string {
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) > 253 || !regexp.MustCompile(`^(?:[^.]{1,63}\.)+[^.]{1,63}$`).MatchString(domain) {
		return "none"
	}
	texts, err := check.resolver.LookupTXT(check.lookups, domain)
	if err != nil && !notFound(err) {
		return "temperror"
	}
	records := slices.DeleteFunc(texts, func(text string) bool {
		return !strings.EqualFold(strings.SplitN(text, " ", 2)[0], "v=spf1")
	})
	if len(records) == 0 {
		return "none"
	}
	terms, wellFormed := parseSPF(records[0])
	if len(records) > 1 || !wellFormed {
		return "permerror"
	}
	// ends tells whether a lookup of a term ends the check, with the result that it then has: a
	// failed lookup, or one more empty answer than the check may get.
	ends := func(err error, answers int) (string, bool) {
		if err != nil && !notFound(err) {
			return "temperror", true
		}
		if answers == 0 {
			check.voids++
		}
		return "permerror", check.voids > 2
	}
	for _, term := range terms {
		target := check.expand(term.domainSpec, domain)
		matches := false
		switch term.mechanism {
		case "all":
			matches = true
		case "ip4", "ip6":
			matches = term.network.Contains(check.peer)
		default:
			if check.queryingTerms++; check.queryingTerms > 10 {
				return "permerror"
			}
		}
		switch term.mechanism {
		case "include":
			switch check.checkHost(target) {
			case "pass":
				matches = true
			case "temperror":
				return "temperror"
			case "permerror", "none":
				return "permerror"
			}
		case "redirect":
			if result := check.checkHost(target); result != "none" {
				return result
			}
			return "permerror"
		case "a", "exists":
			addresses, err := check.resolver.LookupIPAddr(check.lookups, target)
			if result, ended := ends(err, len(addresses)); ended {
				return result
			}
			// exists asks for an A record alone, whatever the peer's address family (section 5.7).
			if term.mechanism == "exists" {
				matches = slices.ContainsFunc(addresses, func(address net.IPAddr) bool { return address.IP.To4() != nil })
			} else {
				matches = check.among(addresses, term.slashBits, term.doubleSlashBits)
			}
		case "mx":
			exchanges, err := check.resolver.LookupMX(check.lookups, target)
			if result, ended := ends(err, len(exchanges)); ended {
				return result
			}
			if len(exchanges) > 10 {
				return "permerror"
			}
			for _, exchange := range exchanges {
				addresses, err := check.resolver.LookupIPAddr(check.lookups, exchange.Host)
				if err != nil && !notFound(err) {
					return "temperror"
				}
				matches = matches || check.among(addresses, term.slashBits, term.doubleSlashBits)
			}
		case "ptr":
			matches = slices.ContainsFunc(check.validatedNames(), func(name string) bool {
				return strings.HasSuffix(strings.ToLower("."+name), strings.ToLower("."+strings.TrimSuffix(target, ".")))
			})
		}
		if matches {
			return term.result
		}
	}
	return "neutral"
}
