package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// certificatesName is the file of the data directory that holds the certificateState. A mailbox's
// name begins with another character than a dot, so the file's name differs from each mailbox's.
const certificatesName = ".certificates.json"

// A certificateState is what the certificates keep on the disk. The keys are PKCS #8 in PEM, and
// Chains holds each certificate chain in PEM under its names, which commas join. KeyServedFrom is
// the time from which the TLSA record lets the certificate key serve, and nil until the record's write.
type certificateState struct {
	AccountKey     string
	CertificateKey string
	Chains         map[string]string
	KeyServedFrom  *time.Time
}

// The certificates hold one certificate for the host name and one for the names of the MTA-STS
// policy, both for the certificate key. The host name's challenge and its TLSA record go to deSEC,
// whose zones' name servers answer at dnsPort. nextAttempt holds the time after a failed order.
type certificates struct {
	path        string
	hostname    string
	mtaSTSNames []string
	desec       desec
	acme        *acmeClient
	resolver    *net.Resolver
	dnsPort     string
	now         func() time.Time

	stateMutex         sync.Mutex
	state              certificateState
	key                *ecdsa.PrivateKey
	servedCertificates map[string]*tls.Certificate
	challenges         map[string]*tls.Certificate
	tlsaAlone          bool
	nextAttempt        map[string]time.Time
	retryWait          map[string]time.Duration
}

// tlsAlpnProtocol is the ALPN protocol of the tls-alpn-01 challenge (RFC 8737 section 6.2).
const tlsAlpnProtocol = "acme-tls/1"

// openCertificates reads the state of the data directory's file, and makes the account key and
// the certificate key where the file lacks them.
func openCertificates(path, hostname string, mtaSTSNames []string, provider desec, directory string) (*certificates, error) {
	opened := &certificates{path: path, hostname: hostname, mtaSTSNames: mtaSTSNames, desec: provider, resolver: net.DefaultResolver, dnsPort: "53", now: time.Now,
		servedCertificates: map[string]*tls.Certificate{}, challenges: map[string]*tls.Certificate{}, nextAttempt: map[string]time.Time{}, retryWait: map[string]time.Duration{}}
	content, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(content, &opened.state)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// A new chain belongs to the state under its names, and the keys stay for the state's whole life.
	if opened.state.Chains == nil {
		opened.state.Chains = map[string]string{}
	}
	keys := []*ecdsa.PrivateKey{nil, nil}
	for index, encoded := range []*string{&opened.state.AccountKey, &opened.state.CertificateKey} {
		if *encoded == "" {
			made, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			encodedPrivateKey, err := x509.MarshalPKCS8PrivateKey(made)
			if err != nil {
				return nil, err
			}
			*encoded = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedPrivateKey}))
			if err := saveJSON(path, opened.state); err != nil {
				return nil, err
			}
		}
		block, _ := pem.Decode([]byte(*encoded))
		if block == nil {
			return nil, fmt.Errorf("%s must hold its keys in PEM.", path)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		isECDSA := false
		if keys[index], isECDSA = parsed.(*ecdsa.PrivateKey); !isECDSA {
			return nil, fmt.Errorf("%s must hold ECDSA keys.", path)
		}
	}
	opened.acme, opened.key = &acmeClient{directory: directory, key: keys[0], client: provider.client}, keys[1]
	for names, chain := range opened.state.Chains {
		if err := opened.serve(names, []byte(chain)); err != nil {
			return nil, err
		}
	}
	return opened, nil
}

// serve makes the chain in PEM the one that the listeners serve for the names.
func (c *certificates) serve(names string, chain []byte) error {
	certificate := &tls.Certificate{PrivateKey: c.key}
	for block, rest := pem.Decode(chain); block != nil; block, rest = pem.Decode(rest) {
		certificate.Certificate = append(certificate.Certificate, block.Bytes)
	}
	if len(certificate.Certificate) == 0 {
		return errors.New("The ACME server's certificate chain must hold a certificate in PEM.")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return err
	}
	if public, isECDSA := leaf.PublicKey.(*ecdsa.PublicKey); !isECDSA || !public.Equal(&c.key.PublicKey) {
		return errors.New("The ACME server's certificate must hold the certificate key.")
	}
	certificate.Leaf = leaf
	c.stateMutex.Lock()
	c.servedCertificates[names] = certificate
	c.stateMutex.Unlock()
	return nil
}

// certificate is a tls.Config's GetCertificate. It answers a tls-alpn-01 validation with the
// challenge's certificate, the names of the MTA-STS policy with their certificate, and every
// other client with the host name's certificate, from the time on that the TLSA record allows.
func (c *certificates) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()
	found := c.servedCertificates[c.hostname]
	switch {
	case slices.Equal(hello.SupportedProtos, []string{tlsAlpnProtocol}):
		found = c.challenges[hello.ServerName]
	case slices.Contains(c.mtaSTSNames, hello.ServerName):
		found = c.servedCertificates[strings.Join(c.mtaSTSNames, ",")]
	case c.state.KeyServedFrom == nil || c.now().Before(*c.state.KeyServedFrom):
		found = nil
	}
	if found == nil {
		return nil, errors.New("The server awaits its certificate for this name, or the time from which its key serves.")
	}
	return found, nil
}

// place returns the zone of the server's deSEC account that holds the name, and the name's subname there.
func (c *certificates) place(ctx context.Context, name string) (zone, subname string, err error) {
	zones, err := c.desec.zones(ctx)
	if err != nil {
		return "", "", err
	}
	zone, subname, found := zoneOf(zones, name)
	if !found {
		return "", "", fmt.Errorf("The deSEC account holds no zone for %s.", name)
	}
	return zone, subname, nil
}

// publishTLSA puts the certificate key's TLSA record beside the RRset's other records before the
// key serves, and makes it the RRset's one record once the key serves. It returns the time of its
// next step, and whether a step remains, which holds until the record stands alone.
func (c *certificates) publishTLSA(ctx context.Context) (time.Time, bool, error) {
	c.stateMutex.Lock()
	servedFrom := c.state.KeyServedFrom
	c.stateMutex.Unlock()
	switch {
	case c.tlsaAlone:
		return time.Time{}, false, nil
	case servedFrom != nil && c.now().Before(*servedFrom):
		return *servedFrom, true, nil
	}
	zone, subname, err := c.place(ctx, "_25._tcp."+c.hostname)
	if err != nil {
		return time.Time{}, false, err
	}
	held, err := c.desec.rrsets(ctx, zone)
	if err != nil {
		return time.Time{}, false, err
	}
	// The record is "3 1 1": the server's own certificate, its public key, and the key's SHA-256 (RFC 7672 section 3.1.1).
	publicKey, err := x509.MarshalPKIXPublicKey(&c.key.PublicKey)
	if err != nil {
		return time.Time{}, false, err
	}
	digest := sha256.Sum256(publicKey)
	record := "3 1 1 " + hex.EncodeToString(digest[:])
	// A resolver may hold an answer that lacks the record for the TTL of the RRset that gave it, or
	// for recordTTL where that is longer. Such an RRset is the name's own with another record, a TLSA
	// or CNAME RRset of a wildcard above the name, or a DNAME RRset above it.
	wait := 0
	var others []string
	for _, rrset := range held {
		above := strings.TrimPrefix(strings.TrimPrefix(rrset.Subname, "*"), ".")
		switch {
		case rrset.Subname == subname && rrset.Type == "TLSA":
			others = slices.DeleteFunc(slices.Clone(rrset.Records), func(other string) bool { return strings.EqualFold(other, record) })
			if len(others) > 0 {
				wait = max(wait, recordTTL, rrset.TTL)
			}
		case (rrset.Type == "DNAME" || strings.HasPrefix(rrset.Subname, "*") && (rrset.Type == "TLSA" || rrset.Type == "CNAME")) && (above == "" || strings.HasSuffix(subname, "."+above)):
			wait = max(wait, recordTTL, rrset.TTL)
		}
	}
	if servedFrom == nil {
		if err := c.desec.write(ctx, zone, []desecRRset{{subname, "TLSA", recordTTL, append(others, record)}}); err != nil {
			return time.Time{}, false, err
		}
		from := c.now().Add(time.Duration(wait) * time.Second)
		c.stateMutex.Lock()
		c.state.KeyServedFrom = &from
		err := saveJSON(c.path, c.state)
		c.stateMutex.Unlock()
		log.Printf("deSEC holds the TLSA record of the certificate key, and the key serves from %s on.", from.Format(time.RFC3339))
		return from, true, err
	}
	if len(others) > 0 {
		if err := c.desec.write(ctx, zone, []desecRRset{{subname, "TLSA", recordTTL, []string{record}}}); err != nil {
			return time.Time{}, false, err
		}
		log.Print("The TLSA record of the certificate key is now the one record of its RRset.")
	}
	c.tlsaAlone = true
	return time.Time{}, false, nil
}

// present puts the response to a name's ACME challenge in place: for the host name the TXT record
// of dns-01 at deSEC, which it awaits at the zone's name servers, and for every other name the
// certificate of tls-alpn-01.
func (c *certificates) present(ctx context.Context, name string, keyAuthorizations map[string]string) (string, func(), error) {
	if name != c.hostname {
		// The certificate holds the key authorization's SHA-256 in the extension of RFC 8737 section 3.
		digest := sha256.Sum256([]byte(keyAuthorizations["tls-alpn-01"]))
		extension, err := asn1.Marshal(digest[:])
		if err != nil {
			return "", nil, err
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: c.now().Add(-time.Hour), NotAfter: c.now().Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}, Critical: true, Value: extension}}}
		encoded, err := x509.CreateCertificate(rand.Reader, template, template, &c.key.PublicKey, c.key)
		if err != nil {
			return "", nil, err
		}
		c.stateMutex.Lock()
		c.challenges[name] = &tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: c.key}
		c.stateMutex.Unlock()
		return "tls-alpn-01", func() {
			c.stateMutex.Lock()
			delete(c.challenges, name)
			c.stateMutex.Unlock()
		}, nil
	}
	zone, subname, err := c.place(ctx, "_acme-challenge."+name)
	if err != nil {
		return "", nil, err
	}
	// The record's text is the key authorization's SHA-256 (RFC 8555 section 8.4).
	digest := sha256.Sum256([]byte(keyAuthorizations["dns-01"]))
	text := base64URL.EncodeToString(digest[:])
	if err := c.desec.write(ctx, zone, []desecRRset{{subname, "TXT", recordTTL, []string{txtRecord(text)}}}); err != nil {
		return "", nil, err
	}
	remove := func() {
		// The removal has a minute of its own, because the order's context may have ended.
		removal, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := c.desec.write(removal, zone, []desecRRset{{Subname: subname, Type: "TXT"}}); err != nil {
			log.Print(err)
		}
	}
	nameServers, err := c.resolver.LookupNS(ctx, zone)
	if err != nil {
		remove()
		return "", nil, err
	}
	// The ACME server asks the zone's name servers, so the challenge waits until each of them
	// answers with the record at one of its addresses.
	for {
		visible := 0
		for _, nameServer := range nameServers {
			addresses, _ := c.resolver.LookupHost(ctx, nameServer.Host)
			if slices.ContainsFunc(addresses, func(address string) bool {
				direct := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(address, c.dnsPort))
				}}
				texts, _ := direct.LookupTXT(ctx, "_acme-challenge."+name+".")
				return slices.Contains(texts, text)
			}) {
				visible++
			}
		}
		if visible == len(nameServers) {
			return "dns-01", remove, nil
		}
		select {
		case <-ctx.Done():
			remove()
			return "", nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// renewDue publishes the TLSA record, obtains each certificate that is missing or has a third of
// its life or less left, and returns the time to wait for the next step. A failed attempt keeps
// the certificate in place and comes again after a minute, and then after twice the last wait, up to six hours.
func (c *certificates) renewDue() time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	next, waits := c.now().Add(time.Minute), true
	if step, remains, err := c.publishTLSA(ctx); err != nil {
		log.Print(err)
	} else {
		next, waits = step, remains
	}
	nameSets := [][]string{{c.hostname}}
	if len(c.mtaSTSNames) > 0 {
		nameSets = append(nameSets, c.mtaSTSNames)
	}
	for _, names := range nameSets {
		joined := strings.Join(names, ",")
		c.stateMutex.Lock()
		held := c.servedCertificates[joined]
		c.stateMutex.Unlock()
		// renewal returns the time at which a third of the certificate's life remains.
		renewal := func(leaf *x509.Certificate) time.Time {
			return leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
		}
		// A failed order sets the time of the next one, and a missing certificate is due at once.
		due, failed := c.nextAttempt[joined]
		switch {
		case failed:
		case held != nil:
			due = renewal(held.Leaf)
		default:
			due = c.now()
		}
		if !c.now().Before(due) {
			chain, err := c.acme.obtain(ctx, names, c.key, c.present)
			if err == nil {
				err = c.serve(joined, chain)
			}
			if err == nil {
				c.stateMutex.Lock()
				c.state.Chains[joined] = string(chain)
				err = saveJSON(c.path, c.state)
				c.stateMutex.Unlock()
			}
			if err != nil {
				c.retryWait[joined] = min(max(2*c.retryWait[joined], time.Minute), 6*time.Hour)
				due = c.now().Add(c.retryWait[joined])
				c.nextAttempt[joined] = due
				log.Printf("The certificate for %s stays as it is, and the next attempt comes at %s: %v", joined, due.Format(time.RFC3339), err)
			} else {
				delete(c.nextAttempt, joined)
				delete(c.retryWait, joined)
				c.stateMutex.Lock()
				due = renewal(c.servedCertificates[joined].Leaf)
				c.stateMutex.Unlock()
				log.Printf("The server holds a new certificate for %s, which it renews at %s.", joined, due.Format(time.RFC3339))
			}
		}
		if !waits || due.Before(next) {
			next, waits = due, true
		}
	}
	return max(next.Sub(c.now()), time.Second)
}
