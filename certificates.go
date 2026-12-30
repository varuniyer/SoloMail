package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	dns01certificates "DNS-01-certificates"
)

// certificatesName and tlsaStateName are the files of the data directory that hold the keys with
// the certificate chains, and the tlsaState. A mailbox's name begins with another character than
// a dot, so each file's name differs from each mailbox's.
const (
	certificatesName = ".certificates.json"
	tlsaStateName    = ".tlsa-state.json"
)

// A tlsaState is what the certificates keep on the disk about the TLSA record. Record is the
// certificate key's record, and KeyServedFrom is the time from which the record lets that key
// serve, and nil until the record's write.
type tlsaState struct {
	Record        string
	KeyServedFrom *time.Time
}

// The certificates hold one certificate for the host name and one for the names of the MTA-STS
// policy, both for the certificate key. The host name's challenge and its TLSA record go to deSEC.
type certificates struct {
	hostname      string
	mtaSTSNames   []string
	chains        *dns01certificates.Certificates
	dns01         dns01certificates.DNS01
	tlsaStatePath string

	stateMutex sync.Mutex
	tlsaState  tlsaState
	challenges map[string]*tls.Certificate
	tlsaAlone  bool
}

// tlsAlpnProtocol is the ALPN protocol of the tls-alpn-01 challenge (RFC 8737 section 6.2).
const tlsAlpnProtocol = "acme-tls/1"

// openCertificates opens the certificates of the data directory's files, whose keys it makes
// where the files lack them.
func openCertificates(dataDirectory, hostname string, mtaSTSNames []string, provider dns01certificates.DeSEC, directory string) (*certificates, error) {
	opened := &certificates{hostname: hostname, mtaSTSNames: mtaSTSNames, dns01: dns01certificates.DNS01{DeSEC: provider, NameServerPort: "53"},
		tlsaStatePath: filepath.Join(dataDirectory, tlsaStateName), challenges: map[string]*tls.Certificate{}}
	nameSets := [][]string{{hostname}}
	if len(mtaSTSNames) > 0 {
		nameSets = append(nameSets, mtaSTSNames)
	}
	var err error
	if opened.chains, err = dns01certificates.Open(filepath.Join(dataDirectory, certificatesName), nameSets, directory, provider.Client, opened.present); err != nil {
		return nil, err
	}
	content, err := os.ReadFile(opened.tlsaStatePath)
	if err == nil {
		err = json.Unmarshal(content, &opened.tlsaState)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The record is "3 1 1": the server's own certificate, its public key, and the key's SHA-256 (RFC 7672 section 3.1.1).
	publicKey, err := x509.MarshalPKIXPublicKey(&opened.chains.CertificateKey().PublicKey)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(publicKey)
	// A stored time belongs to the key whose record the file holds beside it.
	if record := "3 1 1 " + hex.EncodeToString(digest[:]); opened.tlsaState.Record != record {
		opened.tlsaState = tlsaState{Record: record}
	}
	return opened, nil
}

// certificate is a tls.Config's GetCertificate. It answers a tls-alpn-01 validation with the
// challenge's certificate, the names of the MTA-STS policy with their certificate, and every
// other client with the host name's certificate, from the time on that the TLSA record allows.
func (certificateSet *certificates) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	certificateSet.stateMutex.Lock()
	challenge, servedFrom := certificateSet.challenges[hello.ServerName], certificateSet.tlsaState.KeyServedFrom
	certificateSet.stateMutex.Unlock()
	awaited := errors.New("The server awaits its certificate for this name, or the time from which its key serves.")
	switch {
	case slices.Equal(hello.SupportedProtos, []string{tlsAlpnProtocol}):
		if challenge == nil {
			return nil, awaited
		}
		return challenge, nil
	case slices.Contains(certificateSet.mtaSTSNames, hello.ServerName):
	case servedFrom == nil || certificateSet.chains.Now().Before(*servedFrom):
		return nil, awaited
	}
	return certificateSet.chains.GetCertificate(hello)
}

// publishTLSA puts the certificate key's TLSA record beside the RRset's other records before the
// key serves, and makes it the RRset's one record once the key serves. It returns the time of its
// next step, and whether a step remains, which holds until the record stands alone.
func (certificateSet *certificates) publishTLSA(ctx context.Context) (time.Time, bool, error) {
	certificateSet.stateMutex.Lock()
	servedFrom := certificateSet.tlsaState.KeyServedFrom
	certificateSet.stateMutex.Unlock()
	switch {
	case certificateSet.tlsaAlone:
		return time.Time{}, false, nil
	case servedFrom != nil && certificateSet.chains.Now().Before(*servedFrom):
		return *servedFrom, true, nil
	}
	zone, subname, err := certificateSet.dns01.DeSEC.ZoneAndSubname(ctx, "_25._tcp."+certificateSet.hostname)
	if err != nil {
		return time.Time{}, false, err
	}
	held, err := certificateSet.dns01.DeSEC.RRsets(ctx, zone)
	if err != nil {
		return time.Time{}, false, err
	}
	record := certificateSet.tlsaState.Record
	// A resolver may hold an answer that lacks the record for the TTL of the RRset that gave it, or
	// for dns01certificates.RecordTTL where that is longer. Such an RRset is the name's own with another record, a TLSA
	// or CNAME RRset of a wildcard above the name, or a DNAME RRset above it.
	wait := 0
	var others []string
	for _, rrset := range held {
		above := strings.TrimPrefix(strings.TrimPrefix(rrset.Subname, "*"), ".")
		switch {
		case rrset.Subname == subname && rrset.Type == "TLSA":
			others = slices.DeleteFunc(slices.Clone(rrset.Records), func(other string) bool { return strings.EqualFold(other, record) })
			if len(others) > 0 {
				wait = max(wait, dns01certificates.RecordTTL, rrset.TTL)
			}
		case (rrset.Type == "DNAME" || strings.HasPrefix(rrset.Subname, "*") && (rrset.Type == "TLSA" || rrset.Type == "CNAME")) && (above == "" || strings.HasSuffix(subname, "."+above)):
			wait = max(wait, dns01certificates.RecordTTL, rrset.TTL)
		}
	}
	if servedFrom == nil {
		if err := certificateSet.dns01.DeSEC.Write(ctx, zone, []dns01certificates.RRset{{Subname: subname, Type: "TLSA", TTL: dns01certificates.RecordTTL, Records: append(others, record)}}); err != nil {
			return time.Time{}, false, err
		}
		from := certificateSet.chains.Now().Add(time.Duration(wait) * time.Second)
		certificateSet.stateMutex.Lock()
		certificateSet.tlsaState.KeyServedFrom = &from
		err := saveJSON(certificateSet.tlsaStatePath, certificateSet.tlsaState)
		certificateSet.stateMutex.Unlock()
		log.Printf("deSEC holds the TLSA record of the certificate key, and the key serves from %s on.", from.Format(time.RFC3339))
		return from, true, err
	}
	if len(others) > 0 {
		if err := certificateSet.dns01.DeSEC.Write(ctx, zone, []dns01certificates.RRset{{Subname: subname, Type: "TLSA", TTL: dns01certificates.RecordTTL, Records: []string{record}}}); err != nil {
			return time.Time{}, false, err
		}
		log.Print("The TLSA record of the certificate key is now the one record of its RRset.")
	}
	certificateSet.tlsaAlone = true
	return time.Time{}, false, nil
}

// present puts the response to a name's ACME challenge in place: for the host name the TXT record
// of dns-01 at deSEC, and for every other name the certificate of tls-alpn-01.
func (certificateSet *certificates) present(ctx context.Context, name string, keyAuthorizations map[string]string) (string, func(), error) {
	if name != certificateSet.hostname {
		key := certificateSet.chains.CertificateKey()
		// The certificate holds the key authorization's SHA-256 in the extension of RFC 8737 section 3.
		digest := sha256.Sum256([]byte(keyAuthorizations["tls-alpn-01"]))
		extension, err := asn1.Marshal(digest[:])
		if err != nil {
			return "", nil, err
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: certificateSet.chains.Now().Add(-time.Hour), NotAfter: certificateSet.chains.Now().Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}, Critical: true, Value: extension}}}
		encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return "", nil, err
		}
		certificateSet.stateMutex.Lock()
		certificateSet.challenges[name] = &tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key}
		certificateSet.stateMutex.Unlock()
		return "tls-alpn-01", func() {
			certificateSet.stateMutex.Lock()
			delete(certificateSet.challenges, name)
			certificateSet.stateMutex.Unlock()
		}, nil
	}
	return certificateSet.dns01.Present(ctx, name, keyAuthorizations)
}

// renewDue publishes the TLSA record, obtains each certificate that is due, and returns the time
// to wait for the next step. A failed step of the record comes again after a minute.
func (certificateSet *certificates) renewDue() time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	next, waits := certificateSet.chains.Now().Add(time.Minute), true
	if step, remains, err := certificateSet.publishTLSA(ctx); err != nil {
		log.Print(err)
	} else {
		next, waits = step, remains
	}
	wait := certificateSet.chains.RenewDue()
	if waits {
		wait = min(wait, next.Sub(certificateSet.chains.Now()))
	}
	return max(wait, time.Second)
}
