package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dns01certificates "DNS-01-certificates"
	"DNS-01-certificates/acmefake"
	"DNS-01-certificates/desecfake"
)

func TestCertificatesServeTheKeyAfterItsTLSARecordAndRenew(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	authority, authorityRoots := acmefake.Start(t)
	ctx := context.Background()
	// The RRset holds another key's record under a TTL above dns01certificates.RecordTTL, as a server before this one leaves it.
	earlierRecord := "3 1 1 " + strings.Repeat("ab", 32)
	if err := managementClient.Write(ctx, "example.org", []dns01certificates.RRset{{Subname: "_25._tcp.mail", Type: "TLSA", TTL: 2 * dns01certificates.RecordTTL, Records: []string{earlierRecord}}}); err != nil {
		t.Fatal(err)
	}
	serverToken, err := managementClient.CreateToken(ctx, dns01certificates.Token{Name: "the server's token", AllowedSubnets: []string{"127.0.0.1/32"}},
		[][3]string{{"example.org", "_acme-challenge.mail", "TXT"}, {"example.org", "_25._tcp.mail", "TLSA"}})
	if err != nil {
		t.Fatal(err)
	}
	account.Changes = nil

	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	authority.Now = now
	dataDirectory := t.TempDir()
	mtaSTSNames := []string{"mta-sts.example.org", "mta-sts.example.net"}
	dnsPort := desecfake.ServeDNS(t, account, "127.0.0.1:0")
	open := func() *certificates {
		// The ACME client trusts the fake ACME server, and the deSEC client the fake account.
		opened, err := openCertificates(dataDirectory, "mail.example.org", mtaSTSNames, dns01certificates.DeSEC{Client: dns01certificates.HTTPSClient(authorityRoots)}, authority.URL+"/directory")
		if err != nil {
			t.Fatal(err)
		}
		opened.chains.Now = now
		opened.dns01 = dns01certificates.DNS01{DeSEC: dns01certificates.DeSEC{APIURL: managementClient.APIURL, Secret: serverToken.Secret, Client: managementClient.Client}, NameServerPort: dnsPort,
			Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", dnsPort))
			}}}
		return opened
	}
	opened := open()

	// A TLS listener serves the certificates as the server's listeners do, and handshake returns
	// the certificate that a client of the name and the ALPN protocols gets.
	var serving atomic.Pointer[certificates]
	serving.Store(opened)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: []string{"http/1.1", tlsAlpnProtocol},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return serving.Load().certificate(hello) }})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				connection.(*tls.Conn).Handshake()
				connection.Close()
			}()
		}
	}()
	handshake := func(name string, protocols ...string) (*x509.Certificate, error) {
		connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{ServerName: name, NextProtos: protocols, InsecureSkipVerify: true})
		if err != nil {
			return nil, err
		}
		defer connection.Close()
		if len(protocols) > 0 && connection.ConnectionState().NegotiatedProtocol != protocols[0] {
			return nil, fmt.Errorf("the listener chose the protocol %q", connection.ConnectionState().NegotiatedProtocol)
		}
		return connection.ConnectionState().PeerCertificates[0], nil
	}
	// issued returns the certificate that a client of the name gets, which the fake ACME server
	// must have issued for exactly the names and for the time of the clock.
	issued := func(name string, names ...string) *x509.Certificate {
		t.Helper()
		leaf, err := handshake(name)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(authority.Authority)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil || !slices.Equal(leaf.DNSNames, names) {
			t.Fatalf("the certificate for %s holds %v: %v", name, leaf.DNSNames, err)
		}
		return leaf
	}
	tlsaRecords := func() dns01certificates.RRset {
		t.Helper()
		held, err := managementClient.RRsets(ctx, "example.org")
		if err != nil {
			t.Fatal(err)
		}
		for _, rrset := range held {
			if rrset.Type == "TXT" {
				t.Errorf("deSEC still holds the challenge's RRset %+v", rrset)
			}
		}
		return held[slices.IndexFunc(held, func(rrset dns01certificates.RRset) bool {
			return rrset.Subname == "_25._tcp.mail" && rrset.Type == "TLSA"
		})]
	}
	// The ACME server validates the host name by the TXT record that deSEC holds, and each other
	// name by a handshake of the protocol "acme-tls/1" with the listener.
	authority.Validate = func(name, challengeType, keyAuthorization string) error {
		digest := sha256.Sum256([]byte(keyAuthorization))
		if name == "mail.example.org" {
			held, err := managementClient.RRsets(ctx, "example.org")
			if err != nil || challengeType != "dns-01" || !slices.ContainsFunc(held, func(rrset dns01certificates.RRset) bool {
				return rrset.Subname == "_acme-challenge.mail" && rrset.Type == "TXT" && rrset.TTL == dns01certificates.RecordTTL && slices.Equal(rrset.Records, []string{`"` + base64.RawURLEncoding.EncodeToString(digest[:]) + `"`})
			}) {
				t.Errorf("the %s challenge of %s finds the RRsets %+v, %v", challengeType, name, held, err)
				return errors.New("the challenge's record is missing")
			}
			return nil
		}
		leaf, err := handshake(name, tlsAlpnProtocol)
		extension, _ := asn1.Marshal(digest[:])
		if err != nil || challengeType != "tls-alpn-01" || !slices.Equal(leaf.DNSNames, []string{name}) || !slices.ContainsFunc(leaf.Extensions, func(held pkix.Extension) bool {
			return held.Id.String() == "1.3.6.1.5.5.7.1.31" && held.Critical && bytes.Equal(held.Value, extension)
		}) {
			t.Errorf("the %s challenge of %s finds the certificate %+v, %v", challengeType, name, leaf, err)
			return errors.New("the challenge's certificate is missing")
		}
		return nil
	}

	// The first run puts the key's record beside the earlier one and obtains both certificates.
	// The key serves once the earlier RRset's TTL has passed.
	start := now()
	if wait := opened.renewDue(); wait != 2*dns01certificates.RecordTTL*time.Second {
		t.Errorf("the first run waits %v", wait)
	}
	publicKey, _ := x509.MarshalPKIXPublicKey(&opened.chains.CertificateKey().PublicKey)
	keyDigest := sha256.Sum256(publicKey)
	record := "3 1 1 " + hex.EncodeToString(keyDigest[:])
	if held := tlsaRecords(); held.TTL != dns01certificates.RecordTTL || !slices.Equal(held.Records, []string{earlierRecord, record}) {
		t.Errorf("the TLSA RRset after the first run = %+v", held)
	}
	if _, err := handshake("mail.example.org"); err == nil {
		t.Error("the key served before its TLSA record's wait ended")
	}
	issued("mta-sts.example.net", mtaSTSNames...)
	if information, err := os.Stat(filepath.Join(dataDirectory, tlsaStateName)); err != nil || information.Mode().Perm() != 0o600 {
		t.Errorf("the state file's mode = %v, %v", information.Mode(), err)
	}
	clock.Store(start.Add(2*dns01certificates.RecordTTL*time.Second - time.Nanosecond).UnixNano())
	if _, err := handshake("mail.example.org"); err == nil {
		t.Error("the key served a nanosecond before its TLSA record's wait ended")
	}
	clock.Store(start.Add(2 * dns01certificates.RecordTTL * time.Second).UnixNano())
	first := issued("mail.example.org", "mail.example.org")
	if !opened.chains.CertificateKey().PublicKey.Equal(first.PublicKey) {
		t.Error("the certificate holds another key than the certificate key")
	}
	// The next run makes the key's record the RRset's one record and waits for the renewal.
	if wait := opened.renewDue(); wait != first.NotBefore.Add(60*24*time.Hour).Sub(now()) {
		t.Errorf("the run after the key serves waits %v", wait)
	}
	if held := tlsaRecords(); !slices.Equal(held.Records, []string{record}) {
		t.Errorf("the TLSA RRset once the key serves = %+v", held)
	}

	// A new process serves the stored certificates under the stored key and orders nothing.
	opened = open()
	serving.Store(opened)
	if again := issued("mail.example.org", "mail.example.org"); !again.Equal(first) || len(authority.Orders) != 2 {
		t.Errorf("a new process serves %v after %d orders", again.SerialNumber, len(authority.Orders))
	}
	opened.renewDue()
	if len(authority.Orders) != 2 {
		t.Errorf("a new process placed order %d before a renewal was due", len(authority.Orders))
	}

	// With a third of the certificates' life left, a run replaces both for the same key, which
	// the listener serves from then on.
	clock.Store(first.NotBefore.Add(60 * 24 * time.Hour).UnixNano())
	if wait := opened.renewDue(); wait != 60*24*time.Hour {
		t.Errorf("the run that renews waits %v", wait)
	}
	second := issued("mail.example.org", "mail.example.org")
	if second.Equal(first) || !opened.chains.CertificateKey().PublicKey.Equal(second.PublicKey) || !slices.Equal(tlsaRecords().Records, []string{record}) {
		t.Errorf("the renewal serves %v for the key %v", second.SerialNumber, second.PublicKey)
	}
	if policyCertificate := issued("mta-sts.example.org", mtaSTSNames...); !policyCertificate.NotBefore.Equal(second.NotBefore) {
		t.Errorf("the renewal left the certificate of %v in place", mtaSTSNames)
	}

	// While the ACME server fails, the certificate stays, and the attempts come after one minute,
	// then two, then four. The attempt after the failures replaces the certificate.
	authority.Refusing = true
	clock.Store(second.NotBefore.Add(60 * 24 * time.Hour).UnixNano())
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		if waited := opened.renewDue(); waited != wait {
			t.Errorf("a failed renewal waits %v in place of %v", waited, wait)
		}
		if kept := issued("mail.example.org", "mail.example.org"); !kept.Equal(second) {
			t.Errorf("a failed renewal changed the certificate to %v", kept.SerialNumber)
		}
		clock.Add(int64(wait))
	}
	authority.Refusing = false
	if wait := opened.renewDue(); wait != 60*24*time.Hour {
		t.Errorf("the renewal after the failures waits %v", wait)
	}
	if third := issued("mail.example.org", "mail.example.org"); third.Equal(second) || !opened.chains.CertificateKey().PublicKey.Equal(third.PublicKey) {
		t.Errorf("the renewal after the failures serves %v", third.SerialNumber)
	}

	// Each of the server's changes at deSEC is a write of RRsets under the server's token.
	account.StateMutex.Lock()
	defer account.StateMutex.Unlock()
	for _, change := range account.Changes {
		if change != "PATCH /api/v1/domains/example.org/rrsets/ under the server's token" {
			t.Errorf("the server changed deSEC with %q", change)
		}
	}
}

// TestKeyServesAtOnceUnlessAnRRsetAnswersForItsTLSAName starts a server beside each set of RRsets
// and requires the wait before its key serves, and the key's record in the name's RRset.
func TestKeyServesAtOnceUnlessAnRRsetAnswersForItsTLSAName(t *testing.T) {
	ctx := context.Background()
	const zoneOwnRecord = "the key's own record"
	for _, test := range []struct {
		name string
		held []dns01certificates.RRset
		wait time.Duration
	}{
		{"a name without an RRset", nil, 0},
		{"an RRset of the key's own record, as a start without the stored time finds it", []dns01certificates.RRset{{Subname: "_25._tcp.mail", Type: "TLSA", TTL: 2 * dns01certificates.RecordTTL, Records: []string{zoneOwnRecord}}}, 0},
		{"an RRset of another type at the name", []dns01certificates.RRset{{Subname: "_25._tcp.mail", Type: "TXT", TTL: 2 * dns01certificates.RecordTTL, Records: []string{`"a text"`}}}, 0},
		{"a wildcard's TLSA RRset beside the name", []dns01certificates.RRset{{Subname: "*._tcp.other", Type: "TLSA", TTL: 2 * dns01certificates.RecordTTL, Records: []string{"3 1 1 " + strings.Repeat("ab", 32)}}}, 0},
		{"another record under the smallest TTL", []dns01certificates.RRset{{Subname: "_25._tcp.mail", Type: "TLSA", TTL: dns01certificates.RecordTTL, Records: []string{"3 1 1 " + strings.Repeat("ab", 32)}}}, dns01certificates.RecordTTL * time.Second},
		{"another record beside the key's own", []dns01certificates.RRset{{Subname: "_25._tcp.mail", Type: "TLSA", TTL: 2 * dns01certificates.RecordTTL, Records: []string{"3 1 1 " + strings.Repeat("ab", 32), zoneOwnRecord}}}, 2 * dns01certificates.RecordTTL * time.Second},
		{"a wildcard's TLSA RRset above the name", []dns01certificates.RRset{{Subname: "*._tcp.mail", Type: "TLSA", TTL: 3 * dns01certificates.RecordTTL, Records: []string{"3 1 1 " + strings.Repeat("ab", 32)}}}, 3 * dns01certificates.RecordTTL * time.Second},
		{"the zone's wildcard CNAME RRset", []dns01certificates.RRset{{Subname: "*", Type: "CNAME", TTL: 2 * dns01certificates.RecordTTL, Records: []string{"other.example.net."}}}, 2 * dns01certificates.RecordTTL * time.Second},
		{"a DNAME RRset above the name", []dns01certificates.RRset{{Subname: "_tcp.mail", Type: "DNAME", TTL: 2 * dns01certificates.RecordTTL, Records: []string{"other.example.net."}}}, 2 * dns01certificates.RecordTTL * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, managementClient := desecfake.Start(t)
			opened, err := openCertificates(t.TempDir(), "mail.example.org", nil, managementClient, "https://acme.invalid/directory")
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			opened.chains.Now = func() time.Time { return start }
			publicKey, _ := x509.MarshalPKIXPublicKey(&opened.chains.CertificateKey().PublicKey)
			keyDigest := sha256.Sum256(publicKey)
			record := "3 1 1 " + hex.EncodeToString(keyDigest[:])
			for _, rrset := range test.held {
				for index, held := range rrset.Records {
					if held == zoneOwnRecord {
						rrset.Records[index] = record
					}
				}
			}
			if len(test.held) > 0 {
				if err := managementClient.Write(ctx, "example.org", test.held); err != nil {
					t.Fatal(err)
				}
			}
			from, remains, err := opened.publishTLSA(ctx)
			if err != nil || !remains || !from.Equal(start.Add(test.wait)) || !opened.tlsaState.KeyServedFrom.Equal(from) {
				t.Errorf("the key serves %v after the start, with a stored time of %v: %v, %v", from.Sub(start), opened.tlsaState.KeyServedFrom, remains, err)
			}
			held, err := managementClient.RRsets(ctx, "example.org")
			if err != nil {
				t.Fatal(err)
			}
			index := slices.IndexFunc(held, func(rrset dns01certificates.RRset) bool {
				return rrset.Subname == "_25._tcp.mail" && rrset.Type == "TLSA"
			})
			if index < 0 || !slices.Contains(held[index].Records, record) {
				t.Errorf("the RRsets after the start = %+v", held)
			}
		})
	}
}

// TestAStoredTimeServesOnlyTheKeyOfItsRecord starts a server over the files of an earlier one, and
// then over those files without the certificate key.
func TestAStoredTimeServesOnlyTheKeyOfItsRecord(t *testing.T) {
	_, managementClient := desecfake.Start(t)
	dataDirectory := t.TempDir()
	open := func() *certificates {
		t.Helper()
		opened, err := openCertificates(dataDirectory, "mail.example.org", nil, managementClient, "https://acme.invalid/directory")
		if err != nil {
			t.Fatal(err)
		}
		return opened
	}
	first := open()
	from, _, err := first.publishTLSA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if again := open(); again.tlsaState.Record != first.tlsaState.Record || again.tlsaState.KeyServedFrom == nil || !again.tlsaState.KeyServedFrom.Equal(from) {
		t.Errorf("a start with the key holds the record %q and the time %v", again.tlsaState.Record, again.tlsaState.KeyServedFrom)
	}
	if err := os.Remove(filepath.Join(dataDirectory, certificatesName)); err != nil {
		t.Fatal(err)
	}
	if other := open(); other.tlsaState.Record == first.tlsaState.Record || other.tlsaState.KeyServedFrom != nil {
		t.Errorf("a start with a new key holds the record %q and the time %v", other.tlsaState.Record, other.tlsaState.KeyServedFrom)
	}
}
