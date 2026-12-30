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

	dns01certificates "DNS-01-certificates"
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
		records[[2]string{domain, "TXT"}] = []string{dns01certificates.TXTRecord(*spf)}
		records[[2]string{*dkimSelector + "._domainkey." + domain, "TXT"}] = []string{dns01certificates.TXTRecord(dkimRecord)}
		records[[2]string{"_mta-sts." + domain, "TXT"}] = []string{dns01certificates.TXTRecord("v=STSv1; id=" + mtaSTSID(policy))}
		webRecords("mta-sts." + domain)
	}

	secret, err := readSecret(ctx, terminal, "deSEC token that may manage tokens: ")
	if err != nil {
		return err
	}
	managementClient := dns01certificates.DeSEC{APIURL: *apiURL, Secret: secret, Client: dns01certificates.HTTPSClient(roots)}
	tokens, err := managementClient.Tokens(ctx)
	if err != nil {
		return err
	}
	// A run that a signal could not reach leaves its token, which the next run deletes here.
	for _, token := range tokens {
		if token.Name == runTokenName {
			if err := managementClient.DeleteToken(token.ID); err != nil {
				return err
			}
		}
	}
	zones, err := managementClient.Zones(ctx)
	if err != nil {
		return err
	}
	// place returns the zone and the subname of a name, and the RRset of the type at that name.
	place := func(name, rrsetType string) ([3]string, error) {
		zone, subname, found := dns01certificates.ZoneOf(zones, name)
		if !found {
			return [3]string{}, fmt.Errorf("The deSEC account holds no zone for %s.", name)
		}
		return [3]string{zone, subname, rrsetType}, nil
	}
	wanted := map[string][]dns01certificates.RRset{}
	for _, rrset := range slices.SortedFunc(maps.Keys(records), func(first, second [2]string) int { return slices.Compare(first[:], second[:]) }) {
		placed, err := place(rrset[0], rrset[1])
		if err != nil {
			return err
		}
		wanted[placed[0]] = append(wanted[placed[0]], dns01certificates.RRset{Subname: placed[1], Type: rrset[1], TTL: dns01certificates.RecordTTL, Records: records[rrset]})
	}

	// changed holds the RRsets of each zone that differ from the zone's own, and permitted names them.
	changed := map[string][]dns01certificates.RRset{}
	var permitted [][3]string
	for _, zone := range slices.Sorted(maps.Keys(wanted)) {
		held, err := managementClient.RRsets(ctx, zone)
		if err != nil {
			return err
		}
		for _, rrset := range wanted[zone] {
			// heldRecords and heldTTL are those of the zone's RRset, which the zone can lack.
			var heldRecords []string
			heldTTL := rrset.TTL
			if index := slices.IndexFunc(held, func(candidate dns01certificates.RRset) bool {
				return candidate.Subname == rrset.Subname && candidate.Type == rrset.Type
			}); index >= 0 {
				heldRecords, heldTTL = held[index].Records, held[index].TTL
			}
			// A domain's own TXT RRset can hold other services' records beside the SPF record, and they stay.
			if rrset.Type == "TXT" && slices.Contains(domainNames, strings.TrimPrefix(rrset.Subname+"."+zone, ".")) {
				for _, record := range heldRecords {
					if !strings.HasPrefix(strings.ToLower(dns01certificates.TXTContent(record)), "v=spf1") {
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
						contents[index] = dns01certificates.TXTContent(record)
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
		run, err := managementClient.CreateToken(ctx, dns01certificates.Token{Name: runTokenName, MaxAge: &maxAge}, permitted)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, managementClient.DeleteToken(run.ID)) }()
		for _, zone := range slices.Sorted(maps.Keys(changed)) {
			if err := (dns01certificates.DeSEC{APIURL: *apiURL, Secret: run.Secret, Client: managementClient.Client}).Write(ctx, zone, changed[zone]); err != nil {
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
	serverToken := dns01certificates.Token{Name: "solomail " + *hostname, AllowedSubnets: subnets}
	// scopes returns each policy as JSON, in an order that depends on the policies alone.
	scopes := func(policies []dns01certificates.Policy) []string {
		encoded := make([]string, len(policies))
		for index, tokenPolicy := range policies {
			scope, _ := json.Marshal(tokenPolicy)
			encoded[index] = string(scope)
		}
		slices.Sort(encoded)
		return encoded
	}
	wantedPolicies := scopes([]dns01certificates.Policy{{}, {Zone: &challenge[0], Subname: &challenge[1], Type: &challenge[2], PermWrite: true}, {Zone: &tlsa[0], Subname: &tlsa[1], Type: &tlsa[2], PermWrite: true}})
	kept := false
	for _, token := range tokens {
		if token.Name != serverToken.Name {
			continue
		}
		policies, err := managementClient.Policies(ctx, token.ID)
		if err != nil {
			return err
		}
		if !kept && slices.Equal(token.AllowedSubnets, serverToken.AllowedSubnets) && slices.Equal(scopes(policies), wantedPolicies) {
			kept = true
		} else if err := managementClient.DeleteToken(token.ID); err != nil {
			return err
		}
	}
	if kept {
		log.Print("deSEC holds the server's token for this address and these names, and its secret stays the one of the run that created it.")
		return nil
	}
	created, err := managementClient.CreateToken(ctx, serverToken, [][3]string{challenge, tlsa})
	if err != nil {
		return err
	}
	log.Print("deSEC holds a new token for the server, whose secret is the one line of standard output.")
	_, err = fmt.Fprintln(output, created.Secret)
	return err
}
