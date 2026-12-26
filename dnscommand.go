package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// runTokenName is the name of the deSEC token that one run of "solomail dns" creates for its
// writes and deletes at its end.
const runTokenName = "solomail dns"

// dnsCommand writes the DNS records of a mail server to deSEC and creates the server's own deSEC
// token, whose secret it prints to the output. It reads a token that may manage tokens from the
// terminal, and it verifies deSEC against the roots, or against the system's roots when roots is nil.
func dnsCommand(ctx context.Context, arguments []string, terminal *os.File, output io.Writer, roots *x509.CertPool) (result error) {
	flags := flag.NewFlagSet("solomail dns", flag.ContinueOnError)
	hostname := flags.String("hostname", "", "name of the mail server, which each domain's MX record names")
	domains := flags.String("domains", "", "domains that the server receives mail for, separated by commas")
	addresses := flags.String("address", "", "IP addresses of the server, separated by commas")
	spf := flags.String("spf", "", "SPF record of each domain, which begins with v=spf1")
	dkimSelector := flags.String("dkim-selector", "", "selector under which each domain publishes the DKIM key")
	dkimPublicKeyFile := flags.String("dkim-public-key", "", "file that holds the DKIM public key in PEM")
	certificateAuthorityDomain := flags.String("certificate-authority-domain", "letsencrypt.org", "domain name that names the certificate authority in a CAA record")
	mtaSTSPolicy := mtaSTSFlags(flags)
	publicKeyFile := flags.String("pgp-public-key", "", "the server's -pgp-public-key file, with which the command writes the openpgpkey records of the first domain")
	apiURL := flags.String("desec-api", "https://desec.io/api/v1", "URL of deSEC's API")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	// The server's token admits the subnets, and each mta-sts name takes the addresses of each family.
	var subnets []string
	addressRecords := map[string][]string{"A": nil, "AAAA": nil}
	for _, address := range strings.FieldsFunc(*addresses, listSeparator) {
		parsed, err := netip.ParseAddr(address)
		if err != nil {
			return err
		}
		subnets = append(subnets, netip.PrefixFrom(parsed, parsed.BitLen()).String())
		family := "AAAA"
		if parsed.Is4() {
			family = "A"
		}
		addressRecords[family] = append(addressRecords[family], parsed.String())
	}
	if len(subnets) == 0 || *hostname == "" || *domains == "" || !strings.HasPrefix(*spf, "v=spf1") || *dkimSelector == "" || *dkimPublicKeyFile == "" {
		flags.Usage()
		return errors.New("solomail dns takes -hostname, -domains, -address, -spf with an SPF record, -dkim-selector, and -dkim-public-key.")
	}
	policy, err := mtaSTSPolicy(*hostname)
	if err != nil {
		return err
	}
	if *publicKeyFile != "" {
		content, err := os.ReadFile(*publicKeyFile)
		if err == nil {
			_, err = openPGPPublicKey(content)
		}
		if err != nil {
			return err
		}
	}
	dkimPEM, err := os.ReadFile(*dkimPublicKeyFile)
	if err != nil {
		return err
	}
	dkimBlock, _ := pem.Decode(dkimPEM)
	if dkimBlock == nil {
		return errors.New("The file of -dkim-public-key must hold a public key in PEM.")
	}
	dkimKey, err := x509.ParsePKIXPublicKey(dkimBlock.Bytes)
	if err != nil {
		return err
	}
	// RFC 8463 section 4 publishes an Ed25519 key as its 32 bytes, and RFC 6376 section 3.6.1
	// publishes an RSA key as the SubjectPublicKeyInfo that the PEM block holds.
	var dkimRecord string
	switch key := dkimKey.(type) {
	case ed25519.PublicKey:
		dkimRecord = "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(key)
	case *rsa.PublicKey:
		dkimRecord = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(dkimBlock.Bytes)
	default:
		return errors.New("The file of -dkim-public-key must hold an Ed25519 or an RSA key.")
	}

	// records gives the records of each RRset that the command writes, under the RRset's name and type.
	records := map[[2]string][]string{{*hostname, "CAA"}: {`0 issue "` + *certificateAuthorityDomain + `; validationmethods=dns-01"`}}
	domainNames := strings.FieldsFunc(*domains, listSeparator)
	// A web server at the server's addresses answers these names, and proxies them to the server's listener.
	webRecords := func(name string) {
		records[[2]string{name, "A"}] = addressRecords["A"]
		records[[2]string{name, "AAAA"}] = addressRecords["AAAA"]
		records[[2]string{name, "CAA"}] = []string{`0 issue "` + *certificateAuthorityDomain + `; validationmethods=http-01,tls-alpn-01"`}
	}
	// Without the flag, the records of a key that another host publishes stay.
	if *publicKeyFile != "" && len(domainNames) > 0 {
		webRecords("openpgpkey." + domainNames[0])
	}
	for _, domain := range domainNames {
		records[[2]string{domain, "MX"}] = []string{"10 " + *hostname + "."}
		records[[2]string{domain, "TXT"}] = []string{txtRecord(*spf)}
		records[[2]string{*dkimSelector + "._domainkey." + domain, "TXT"}] = []string{txtRecord(dkimRecord)}
		records[[2]string{"_mta-sts." + domain, "TXT"}] = []string{txtRecord("v=STSv1; id=" + mtaSTSID(policy))}
		webRecords("mta-sts." + domain)
	}

	secret, err := readSecret(ctx, terminal, "deSEC token that may manage tokens: ")
	if err != nil {
		return err
	}
	managementClient := desec{*apiURL, secret, httpsClient(roots)}
	tokens, err := managementClient.tokens(ctx)
	if err != nil {
		return err
	}
	// A run that a signal could not reach leaves its token, which the next run deletes here.
	for _, token := range tokens {
		if token.Name == runTokenName {
			if err := managementClient.deleteToken(token.ID); err != nil {
				return err
			}
		}
	}
	zones, err := managementClient.zones(ctx)
	if err != nil {
		return err
	}
	// place returns the zone and the subname of a name, and the RRset of the type at that name.
	place := func(name, rrsetType string) ([3]string, error) {
		zone, subname, found := zoneOf(zones, name)
		if !found {
			return [3]string{}, fmt.Errorf("The deSEC account holds no zone for %s.", name)
		}
		return [3]string{zone, subname, rrsetType}, nil
	}
	wanted := map[string][]desecRRset{}
	for _, rrset := range slices.SortedFunc(maps.Keys(records), func(first, second [2]string) int { return slices.Compare(first[:], second[:]) }) {
		placed, err := place(rrset[0], rrset[1])
		if err != nil {
			return err
		}
		wanted[placed[0]] = append(wanted[placed[0]], desecRRset{placed[1], rrset[1], recordTTL, records[rrset]})
	}

	// changed holds the RRsets of each zone that differ from the zone's own, and permitted names them.
	changed := map[string][]desecRRset{}
	var permitted [][3]string
	for _, zone := range slices.Sorted(maps.Keys(wanted)) {
		held, err := managementClient.rrsets(ctx, zone)
		if err != nil {
			return err
		}
		for _, rrset := range wanted[zone] {
			// heldRecords and heldTTL are those of the zone's RRset, which the zone can lack.
			var heldRecords []string
			heldTTL := rrset.TTL
			if index := slices.IndexFunc(held, func(candidate desecRRset) bool {
				return candidate.Subname == rrset.Subname && candidate.Type == rrset.Type
			}); index >= 0 {
				heldRecords, heldTTL = held[index].Records, held[index].TTL
			}
			// A domain's own TXT RRset can hold other services' records beside the SPF record, and they stay.
			if rrset.Type == "TXT" && slices.Contains(domainNames, strings.TrimPrefix(rrset.Subname+"."+zone, ".")) {
				for _, record := range heldRecords {
					if !strings.HasPrefix(strings.ToLower(txtContent(record)), "v=spf1") {
						rrset.Records = append(rrset.Records, record)
					}
				}
			}
			// deSEC may hold a TXT record in other strings than the command writes, so the texts decide.
			content := func(records []string) []string {
				contents := make([]string, len(records))
				for index, record := range records {
					contents[index] = record
					if rrset.Type == "TXT" {
						contents[index] = txtContent(record)
					}
				}
				slices.Sort(contents)
				return contents
			}
			if heldTTL != rrset.TTL || !slices.Equal(content(heldRecords), content(rrset.Records)) {
				changed[zone] = append(changed[zone], rrset)
				permitted = append(permitted, [3]string{zone, rrset.Subname, rrset.Type})
			}
		}
	}
	if len(permitted) == 0 {
		log.Print("deSEC holds each record as the flags give it.")
	} else {
		maxAge := "04:00:00"
		run, err := managementClient.createToken(ctx, desecToken{Name: runTokenName, MaxAge: &maxAge}, permitted)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, managementClient.deleteToken(run.ID)) }()
		for _, zone := range slices.Sorted(maps.Keys(changed)) {
			if err := (desec{*apiURL, run.Secret, managementClient.client}).write(ctx, zone, changed[zone]); err != nil {
				return err
			}
			for _, rrset := range changed[zone] {
				log.Printf("deSEC now holds the %s records of %s as the flags give them.", rrset.Type, strings.TrimPrefix(rrset.Subname+"."+zone, "."))
			}
		}
	}

	// The server's token may write the ACME challenge and the TLSA record of the host name alone,
	// and only from the server's address.
	challenge, err := place("_acme-challenge."+*hostname, "TXT")
	if err != nil {
		return err
	}
	tlsa, err := place("_25._tcp."+*hostname, "TLSA")
	if err != nil {
		return err
	}
	serverToken := desecToken{Name: "solomail " + *hostname, AllowedSubnets: subnets}
	// scopes returns each policy as JSON, in an order that depends on the policies alone.
	scopes := func(policies []desecPolicy) []string {
		encoded := make([]string, len(policies))
		for index, tokenPolicy := range policies {
			scope, _ := json.Marshal(tokenPolicy)
			encoded[index] = string(scope)
		}
		slices.Sort(encoded)
		return encoded
	}
	wantedPolicies := scopes([]desecPolicy{{}, {&challenge[0], &challenge[1], &challenge[2], true}, {&tlsa[0], &tlsa[1], &tlsa[2], true}})
	kept := false
	for _, token := range tokens {
		if token.Name != serverToken.Name {
			continue
		}
		policies, err := managementClient.policies(ctx, token.ID)
		if err != nil {
			return err
		}
		if !kept && slices.Equal(token.AllowedSubnets, serverToken.AllowedSubnets) && slices.Equal(scopes(policies), wantedPolicies) {
			kept = true
		} else if err := managementClient.deleteToken(token.ID); err != nil {
			return err
		}
	}
	if kept {
		log.Print("deSEC holds the server's token for this address and these names, and its secret stays the one of the run that created it.")
		return nil
	}
	created, err := managementClient.createToken(ctx, serverToken, [][3]string{challenge, tlsa})
	if err != nil {
		return err
	}
	log.Print("deSEC holds a new token for the server, whose secret is the one line of standard output.")
	_, err = fmt.Fprintln(output, created.Secret)
	return err
}
