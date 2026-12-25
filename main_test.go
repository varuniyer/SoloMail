package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	client "net/smtp"
	"net/textproto"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

const (
	serverName     = "mail.example.org"
	messageBytes   = 1000
	recipientLimit = 3
	// A test server outwaits a loaded machine. A test of a timeout gives its server the short one.
	timeout             = time.Minute
	messageTimeout      = 90 * time.Second
	shortTimeout        = time.Second
	shortMessageTimeout = 1500 * time.Millisecond
)

// A fakeResolver answers a TXT lookup from its records and an address lookup from its addresses,
// reports a temporary failure for each name in failing, answers a name in unansweredNames only when the
// lookup's context ends, and finds nothing in every other lookup.
type fakeResolver struct {
	records         map[string][]string
	addresses       map[string][]net.IPAddr
	failing         map[string]bool
	unansweredNames map[string]bool
}

func (fakeDNS fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	name = strings.TrimSuffix(name, ".")
	if fakeDNS.failing[name] {
		return nil, &net.DNSError{Name: name, IsTemporary: true}
	}
	if records, found := fakeDNS.records[name]; found {
		return records, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (fakeDNS fakeResolver) LookupIPAddr(lookups context.Context, name string) ([]net.IPAddr, error) {
	if fakeDNS.unansweredNames[name] {
		<-lookups.Done()
		return nil, lookups.Err()
	}
	if fakeDNS.failing[name] {
		return nil, &net.DNSError{Name: name, IsTemporary: true}
	}
	if addresses, found := fakeDNS.addresses[name]; found {
		return addresses, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (fakeResolver) LookupAddr(_ context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

// testCertificate makes a certificate for the IP address and returns it with a pool that trusts it alone.
func testCertificate(t testing.TB, address net.IP) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{address},
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(certificate)
	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key}, trusted
}

// start serves a new data directory on a loopback port for me@example.org and example.net, with a
// certificate for the listener's IP address and the resolver in place of DNS. It returns the
// listener's address, the store, and a client's TLS settings that trust the certificate alone.
func start(t *testing.T, resolver fakeResolver) (string, *store, *tls.Config) {
	return startWithTimeouts(t, resolver, timeout, messageTimeout)
}

// startWithTimeouts is start with the server's two timeouts.
func startWithTimeouts(t *testing.T, resolver fakeResolver, timeout, messageTimeout time.Duration) (string, *store, *tls.Config) {
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	certificate, trusted := testCertificate(t, listener.Addr().(*net.TCPAddr).IP)
	serving := &server{largeMessages: newLargeMessages(2), hostname: serverName, messageBytes: messageBytes, recipientLimit: recipientLimit, timeout: timeout, messageTimeout: messageTimeout,
		encryption: &tls.Config{Certificates: []tls.Certificate{certificate}},
		newSession: (&backend{hostname: serverName, store: data, recipients: map[string]bool{"me@example.org": true, "example.net": true}, resolver: resolver, blocklists: []string{"blocklist.example"}}).newSession}
	go serving.serve(listener)
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String(), data, &tls.Config{RootCAs: trusted, ServerName: listener.Addr().(*net.TCPAddr).IP.String()}
}

// connect returns a connection that gave the HELO name and that STARTTLS has encrypted under the
// settings.
func connect(t *testing.T, address string, encryption *tls.Config, name string) *client.Client {
	connection, err := client.Dial(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	if err := connection.Hello(name); err != nil {
		t.Fatal(err)
	}
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	return connection
}

// send offers the server one message from the sender for the recipients and returns the code of the first reply
// that refuses a step, or 250 once the server has answered the message's last line.
func send(t *testing.T, connection *client.Client, sender string, recipients []string, message string) int {
	err := connection.Mail(sender)
	for _, recipient := range recipients {
		if err == nil {
			err = connection.Rcpt(recipient)
		}
	}
	if err == nil {
		writer, dataErr := connection.Data()
		if err = dataErr; err == nil {
			if _, err = writer.Write([]byte(message)); err != nil {
				t.Fatal(err)
			}
			err = writer.Close()
		}
	}
	var refusal *textproto.Error
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	if err != nil {
		t.Fatal(err)
	}
	return 250
}

func mailboxNamed(t *testing.T, data *store, name string) *mailbox {
	opened, err := data.mailbox(name)
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

// prepended reads the mailbox's message with the UID, which must end with the message that the
// client sent, and returns the header lines that the server put before it.
func prepended(t *testing.T, stored *mailbox, uid uint32, message string) []string {
	content, err := os.ReadFile(stored.messagePath(uid))
	if err != nil {
		t.Fatal(err)
	}
	headers, found := strings.CutSuffix(string(content), "\r\n"+message)
	if !found {
		t.Fatalf("UID %d holds %q", uid, content)
	}
	return strings.Split(headers, "\r\n")
}

// reported parses the Authentication-Results header that ends the prepended lines, which must carry
// the server's name, and returns its results.
func reported(t *testing.T, headers []string) []authres.Result {
	value, _ := strings.CutPrefix(headers[len(headers)-1], "Authentication-Results: ")
	identifier, results, err := authres.Parse(value)
	if err != nil || identifier != serverName {
		t.Fatalf("the server reported %q, %v", value, err)
	}
	return results
}

// signingKey makes a DKIM key and returns it with the TXT record that publishes it.
func signingKey(t *testing.T) (crypto.Signer, string) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)
}

// signed returns the message under a DKIM signature of the key for the domain and the selector "selector".
func signed(t *testing.T, key crypto.Signer, domain, message string) string {
	var signature strings.Builder
	if err := dkim.Sign(&signature, strings.NewReader(message), &dkim.SignOptions{Domain: domain, Selector: "selector", Signer: key}); err != nil {
		t.Fatal(err)
	}
	return signature.String()
}

// storedUIDs lists the UIDs of the mailbox's messages in increasing order.
func storedUIDs(t *testing.T, stored *mailbox) []uint32 {
	entries, err := os.ReadDir(stored.directory)
	if err != nil {
		t.Fatal(err)
	}
	var uids []uint32
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			uid, err := strconv.ParseUint(entry.Name(), 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			uids = append(uids, uint32(uid))
		}
	}
	slices.Sort(uids)
	return uids
}

func TestAcceptedRecipientsReachTheInbox(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	connection := connect(t, address, encryption, "client.example")
	for index, accepted := range []struct {
		recipients  []string
		deliveredTo []string
	}{
		{[]string{"me@example.org"}, []string{"Delivered-To: me@example.org"}},
		{[]string{"any.local-part@example.net"}, []string{"Delivered-To: any.local-part@example.net"}},
		{[]string{"ME@Example.Org", "other@EXAMPLE.net"}, []string{"Delivered-To: ME@Example.Org", "Delivered-To: other@EXAMPLE.net"}},
	} {
		message := "From: someone@example.com\r\nSubject: message " + strconv.Itoa(index) + "\r\n\r\nA line of text.\r\n"
		if code := send(t, connection, "sender@example.com", accepted.recipients, message); code != 250 {
			t.Fatalf("the server answered %d for %v", code, accepted.recipients)
		}
		uids := storedUIDs(t, opened)
		if len(uids) != index+1 || index > 0 && uids[index] <= uids[index-1] {
			t.Fatalf("after message %d the mailbox holds the UIDs %v", index, uids)
		}
		headers := prepended(t, opened, uids[index], message)
		if deliveredTo := headers[1 : len(headers)-2]; !slices.Equal(deliveredTo, accepted.deliveredTo) {
			t.Errorf("UID %d begins with %q", uids[index], deliveredTo)
		}
	}
}

func TestReturnPathHoldsTheMailFromAddress(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	connection := connect(t, address, encryption, "client.example")
	kept := "From: someone@example.com\r\nSubject: returned\r\n\r\nReturn-Path: <a.body.line@example.com>\r\n"
	for index, sender := range []string{"sender@example.com", ""} {
		message := "Return-Path: <forged@example.com>\r\nRETURN-PATH:\r\n\t<folded@example.com>\r\n" + kept
		if code := send(t, connection, sender, []string{"me@example.org"}, message); code != 250 {
			t.Fatalf("the server answered %d for the sender %q", code, sender)
		}
		if returnPath := prepended(t, opened, storedUIDs(t, opened)[index], kept)[0]; returnPath != "Return-Path: <"+sender+">" {
			t.Errorf("the message from %q begins with %q", sender, returnPath)
		}
	}
}

func TestOtherRecipientsAreRefused(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	for _, recipients := range [][]string{{"other@example.org"}, {"me@example.com"}, {"me@sub.example.net"}, {"postmaster"}, {"me@example.org", "me@example.com"}} {
		if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", recipients, "From: someone@example.com\r\nSubject: refused\r\n\r\n"); code != 550 {
			t.Errorf("the server answered %d for %v", code, recipients)
		}
	}
	if uids := storedUIDs(t, opened); len(uids) != 0 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestMailWaitsForSTARTTLS(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	connection, err := client.Dial(address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	message := "From: someone@example.com\r\nSubject: sent twice\r\n\r\n"
	if code := send(t, connection, "sender@example.com", []string{"me@example.org"}, message); code != 530 {
		t.Errorf("the server answered %d in plain text", code)
	}
	if uids := storedUIDs(t, opened); len(uids) != 0 {
		t.Errorf("the mailbox holds the UIDs %v after the plain text attempt", uids)
	}
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	if code := send(t, connection, "sender@example.com", []string{"me@example.org"}, message); code != 250 {
		t.Errorf("the server answered %d after STARTTLS", code)
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v after STARTTLS", uids)
	}
}

func TestReceivedHeaderDescribesTheConnection(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	dialed, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	connection, err := client.NewClient(dialed, encryption.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Hello("client(1).example"); err != nil {
		t.Fatal(err)
	}
	// The client offers one TLS version and one cipher suite, which the header then names.
	encryption.MaxVersion = tls.VersionTLS12
	encryption.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	if err := connection.StartTLS(encryption); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Truncate(time.Second)
	message := "From: someone@example.com\r\nSubject: traced\r\n\r\n"
	if code := send(t, connection, "sender@example.com", []string{"me@example.org"}, message); code != 250 {
		t.Fatalf("the server answered %d", code)
	}
	received := prepended(t, opened, storedUIDs(t, opened)[0], message)[2]
	date, found := strings.CutPrefix(received, fmt.Sprintf("Received: from client?1?.example (%s) by %s with ESMTPS (TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); ", dialed.LocalAddr(), serverName))
	parsedDate, err := time.Parse(time.RFC1123Z, date)
	if !found || err != nil || parsedDate.Before(before) || parsedDate.After(time.Now()) {
		t.Errorf("the message begins with %q, %v", received, err)
	}
}

func TestMessageSizeLimit(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	header := "From: someone@example.com\r\n\r\n"
	connection := connect(t, address, encryption, "client.example")
	if _, advertised := connection.Extension("SIZE"); advertised != strconv.Itoa(messageBytes) {
		t.Errorf("the server advertises the size %q", advertised)
	}
	if code := send(t, connection, "sender@example.com", []string{"me@example.org"}, header+strings.Repeat("a", messageBytes-2-len(header))+"\r\n"); code != 250 {
		t.Errorf("the server answered %d for a message of %d bytes", code, messageBytes)
	}
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, header+strings.Repeat("a", messageBytes-1-len(header))+"\r\n"); code != 552 {
		t.Errorf("the server answered %d for a message of %d bytes", code, messageBytes+1)
	}
	entries, err := os.ReadDir(opened.directory)
	if err != nil || len(entries) != 2 {
		t.Errorf("the mailbox directory holds %v, %v", entries, err)
	}
}

func TestRecipientLimit(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	recipients := slices.Repeat([]string{"me@example.org"}, recipientLimit)
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", recipients, "From: someone@example.com\r\nSubject: at the limit\r\n\r\n"); code != 250 {
		t.Errorf("the server answered %d for %d recipients", code, recipientLimit)
	}
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", append(recipients, "me@example.org"), "From: someone@example.com\r\nSubject: over the limit\r\n\r\n"); code != 452 {
		t.Errorf("the server answered %d for %d recipients", code, recipientLimit+1)
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestIdleConnectionEnds(t *testing.T) {
	address, _, encryption := startWithTimeouts(t, fakeResolver{}, shortTimeout, messageTimeout)
	connected := time.Now()
	connection := connect(t, address, encryption, "client.example")
	if _, _, err := connection.Text.ReadCodeLine(421); err != nil {
		t.Fatal(err)
	}
	if idle := time.Since(connected); idle < shortTimeout {
		t.Errorf("the server ended the connection after %v", idle)
	}
}

func TestSPFResultIsReported(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{
		records: map[string][]string{
			"pass.example":     {"v=spf1 ip4:127.0.0.1 -all"},
			"fail.example":     {"v=spf1 -all"},
			"softfail.example": {"v=spf1 ~all"},
			"helo.example":     {"v=spf1 ip4:127.0.0.1 -all"},
		},
		failing: map[string]bool{"temperror.example": true},
	})
	opened := mailboxNamed(t, data, "INBOX")
	for index, checked := range []struct {
		sender string
		report authres.SPFResult
	}{
		{"someone@pass.example", authres.SPFResult{Value: authres.ResultPass, From: "pass.example"}},
		{"someone@fail.example", authres.SPFResult{Value: authres.ResultFail, From: "fail.example"}},
		{"someone@softfail.example", authres.SPFResult{Value: authres.ResultSoftFail, From: "softfail.example"}},
		{"someone@none.example", authres.SPFResult{Value: authres.ResultNone, From: "none.example"}},
		{"someone@temperror.example", authres.SPFResult{Value: authres.ResultTempError, From: "temperror.example"}},
		{"", authres.SPFResult{Value: authres.ResultPass, Helo: "helo.example"}},
	} {
		message := "From: someone@example.com\r\nSubject: checked\r\n\r\n"
		if code := send(t, connect(t, address, encryption, "helo.example"), checked.sender, []string{"me@example.org"}, message); code != 250 {
			t.Fatalf("the server answered %d for the sender %q", code, checked.sender)
		}
		results := reported(t, prepended(t, opened, storedUIDs(t, opened)[index], message))
		if report, isSPF := results[0].(*authres.SPFResult); !isSPF || *report != checked.report {
			t.Errorf("the sender %q got the result %+v", checked.sender, results[0])
		}
	}
}

func TestDKIMResultsAreReported(t *testing.T) {
	key, record := signingKey(t)
	address, data, encryption := start(t, fakeResolver{
		records: map[string][]string{"selector._domainkey.published.example": {record}},
		failing: map[string]bool{"selector._domainkey.failing.example": true},
	})
	opened := mailboxNamed(t, data, "INBOX")
	message := "From: someone@published.example\r\nSubject: signed\r\n\r\nThe signed body.\r\n"
	for index, checked := range []struct {
		message string
		reports []authres.DKIMResult
	}{
		{signed(t, key, "published.example", message), []authres.DKIMResult{{Value: authres.ResultPass, Domain: "published.example"}}},
		{strings.Replace(signed(t, key, "published.example", message), "signed body", "changed body", 1), []authres.DKIMResult{{Value: authres.ResultFail, Domain: "published.example"}}},
		{signed(t, key, "unpublished.example", message), []authres.DKIMResult{{Value: authres.ResultPermError, Domain: "unpublished.example"}}},
		{signed(t, key, "failing.example", message), []authres.DKIMResult{{Value: authres.ResultTempError, Domain: "failing.example"}}},
		{signed(t, key, "unpublished.example", signed(t, key, "published.example", message)), []authres.DKIMResult{
			{Value: authres.ResultPermError, Domain: "unpublished.example"},
			{Value: authres.ResultPass, Domain: "published.example"},
		}},
		{message, []authres.DKIMResult{{Value: authres.ResultNone}}},
		{"From: someone@example.com\r\nSubject: a header without its empty line\r\n", []authres.DKIMResult{{Value: authres.ResultPermError}}},
	} {
		if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, checked.message); code != 250 {
			t.Fatalf("the server answered %d for message %d", code, index)
		}
		var reports []authres.DKIMResult
		for _, result := range reported(t, prepended(t, opened, storedUIDs(t, opened)[index], checked.message)) {
			if report, isDKIM := result.(*authres.DKIMResult); isDKIM {
				reports = append(reports, *report)
			}
		}
		if !slices.Equal(reports, checked.reports) {
			t.Errorf("message %d got the results %+v", index, reports)
		}
	}
}

func TestDMARCDecidesWhatHappensToAMessage(t *testing.T) {
	key, keyRecord := signingKey(t)
	authorized := []string{"v=spf1 ip4:127.0.0.1 -all"}
	address, data, encryption := start(t, fakeResolver{
		records: map[string][]string{
			"reject.example":                            authorized,
			"_dmarc.reject.example":                     {"v=DMARC1; p=reject"},
			"selector._domainkey.reject.example":        {keyRecord},
			"selector._domainkey.mail.reject.example":   {keyRecord},
			"mail.reject.example":                       authorized,
			"strict.example":                            authorized,
			"mail.strict.example":                       authorized,
			"_dmarc.strict.example":                     {"v=DMARC1; p=reject; adkim=s; aspf=s"},
			"selector._domainkey.strict.example":        {keyRecord},
			"selector._domainkey.mail.strict.example":   {keyRecord},
			"_dmarc.quarantine.example":                 {"v=DMARC1; p=quarantine"},
			"selector._domainkey.quarantine.example":    {keyRecord},
			"_dmarc.none.example":                       {"v=DMARC1; p=none"},
			"_dmarc.subdomains.example":                 {"v=DMARC1; p=none; sp=reject"},
			"_dmarc.malformed.example":                  {"v=DMARC1; p=unknown"},
			"selector._domainkey.other.example":         {keyRecord},
			"selector._domainkey.second.reject.example": {keyRecord},
		},
		failing: map[string]bool{
			"selector._domainkey.failing.reject.example": true,
			"selector._domainkey.failing.none.example":   true,
			"failing.reject.example":                     true,
			"_dmarc.failing.example":                     true,
		},
	})
	stored := map[string]int{}
	for _, decided := range []struct {
		name    string
		sender  string
		from    string
		signers []string
		code    int
		mailbox string
		result  authres.ResultValue
	}{
		{"aligned SPF alone", "bounces@reject.example", "reject.example", nil, 250, "INBOX", authres.ResultPass},
		{"aligned DKIM alone", "bounces@other.example", "reject.example", []string{"reject.example"}, 250, "INBOX", authres.ResultPass},
		{"a From domain in capitals", "bounces@reject.example", "REJECT.example", nil, 250, "INBOX", authres.ResultPass},
		{"a From domain in capitals under reject", "bounces@other.example", "REJECT.example", nil, 550, "", ""},
		{"neither check under reject", "bounces@other.example", "reject.example", nil, 550, "", ""},
		{"an unaligned DKIM pass under reject", "bounces@other.example", "reject.example", []string{"other.example"}, 550, "", ""},
		{"neither check under quarantine", "bounces@other.example", "quarantine.example", nil, 250, "Junk", authres.ResultFail},
		{"an aligned pass under quarantine", "bounces@other.example", "quarantine.example", []string{"quarantine.example"}, 250, "INBOX", authres.ResultPass},
		{"neither check under none", "bounces@other.example", "none.example", nil, 250, "INBOX", authres.ResultFail},
		{"relaxed SPF from a subdomain", "bounces@mail.reject.example", "reject.example", nil, 250, "INBOX", authres.ResultPass},
		{"relaxed DKIM from a subdomain", "bounces@other.example", "reject.example", []string{"mail.reject.example"}, 250, "INBOX", authres.ResultPass},
		{"strict SPF from a subdomain", "bounces@mail.strict.example", "strict.example", nil, 550, "", ""},
		{"strict DKIM from a subdomain", "bounces@other.example", "strict.example", []string{"mail.strict.example"}, 550, "", ""},
		{"strict DKIM from the same domain", "bounces@other.example", "strict.example", []string{"strict.example"}, 250, "INBOX", authres.ResultPass},
		{"the subdomain policy", "bounces@other.example", "sub.subdomains.example", nil, 550, "", ""},
		{"the domain's own policy beside a subdomain policy", "bounces@other.example", "subdomains.example", nil, 250, "INBOX", authres.ResultFail},
		{"a domain without a record", "bounces@other.example", "unpublished.example", nil, 250, "INBOX", authres.ResultNone},
		{"a record with an unknown policy", "bounces@other.example", "malformed.example", nil, 250, "INBOX", authres.ResultPermError},
		{"a failing lookup of the record", "bounces@reject.example", "failing.example", nil, 451, "", ""},
		{"a failing lookup of the only aligned key under reject", "bounces@other.example", "reject.example", []string{"failing.reject.example"}, 451, "", ""},
		{"a failing lookup of the aligned SPF record under reject", "bounces@failing.reject.example", "reject.example", nil, 451, "", ""},
		{"a failing lookup of one key beside an aligned pass", "bounces@other.example", "reject.example", []string{"failing.reject.example", "second.reject.example"}, 250, "INBOX", authres.ResultPass},
		{"a failing lookup of the only aligned key under none", "bounces@other.example", "none.example", []string{"failing.none.example"}, 250, "INBOX", authres.ResultTempError},
	} {
		message := "From: Someone <someone@" + decided.from + ">\r\nSubject: " + decided.name + "\r\n\r\nA line of text.\r\n"
		for _, signer := range decided.signers {
			message = signed(t, key, signer, message)
		}
		if code := send(t, connect(t, address, encryption, "client.example"), decided.sender, []string{"me@example.org"}, message); code != decided.code {
			t.Errorf("the server answered %d for %s", code, decided.name)
		}
		if decided.code == 250 {
			stored[decided.mailbox]++
		}
		for _, name := range []string{"INBOX", "Junk"} {
			if uids := storedUIDs(t, mailboxNamed(t, data, name)); len(uids) != stored[name] {
				t.Fatalf("%s holds the UIDs %v after %s", name, uids, decided.name)
			}
		}
		if decided.code == 250 {
			opened := mailboxNamed(t, data, decided.mailbox)
			results := reported(t, prepended(t, opened, storedUIDs(t, opened)[stored[decided.mailbox]-1], message))
			if report, isDMARC := results[len(results)-1].(*authres.DMARCResult); !isDMARC || report.Value != decided.result || report.From != decided.from {
				t.Errorf("the server reported %+v for %s", results[len(results)-1], decided.name)
			}
		}
	}
}

func TestMessageNeedsOneFromAddress(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	for _, header := range []string{
		"Subject: without a From header\r\n",
		"From: first@example.com\r\nFrom: second@example.com\r\n",
		"From: first@example.com, second@example.com\r\n",
		"From: an unreadable address\r\n",
	} {
		if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, header+"\r\nA line of text.\r\n"); code != 550 {
			t.Errorf("the server answered %d for the header %q", code, header)
		}
	}
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, "FROM : \"One, Person\"\r\n <one@example.com>\r\n\r\nA line of text.\r\n"); code != 250 {
		t.Errorf("the server answered %d for one folded From header", code)
	}
	if uids := storedUIDs(t, opened); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestForgedAuthenticationResultsAreRemoved(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{})
	opened := mailboxNamed(t, data, "INBOX")
	kept := "Authentication-Results: other.example.net; spf=pass smtp.mailfrom=example.com\r\n"
	rest := "From: someone@example.com\r\nSubject: forged\r\n\r\nAuthentication-Results: " + serverName + "; a line of the body\r\n"
	message := "Authentication-Results: " + serverName + "; dmarc=pass header.from=example.com\r\n" + kept +
		"AUTHENTICATION-RESULTS: " + strings.ToUpper(serverName) + ";\r\n\tspf=pass smtp.mailfrom=example.com\r\n" +
		"Authentication-Results: an unreadable value\r\n" + rest
	if code := send(t, connect(t, address, encryption, "client.example"), "sender@example.com", []string{"me@example.org"}, message); code != 250 {
		t.Fatalf("the server answered %d", code)
	}
	headers := prepended(t, opened, storedUIDs(t, opened)[0], kept+rest)
	if len(headers) != 4 {
		t.Errorf("the server put %q before the kept fields", headers)
	}
	for _, result := range reported(t, headers) {
		if report, isDMARC := result.(*authres.DMARCResult); isDMARC && report.Value != authres.ResultNone {
			t.Errorf("the server reported %+v", report)
		}
	}
}

func TestBlocklisted(t *testing.T) {
	listing := []net.IPAddr{{IP: net.IPv4(127, 0, 0, 2)}}
	resolver := fakeResolver{
		addresses: map[string][]net.IPAddr{
			"2.0.0.127.first.example":  listing,
			"5.0.0.127.second.example": listing,
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.first.example": listing,
			"4.0.0.127.first.example": {{IP: net.IPv4(127, 255, 255, 254)}},
			"8.0.0.127.first.example": {{IP: net.IPv4(192, 0, 2, 1)}},
		},
		failing:         map[string]bool{"6.0.0.127.first.example": true},
		unansweredNames: map[string]bool{"7.0.0.127.first.example": true},
	}
	for _, looked := range []struct {
		peer   string
		listed bool
	}{
		{"127.0.0.2", true},
		{"2001:db8::1", true},
		{"127.0.0.3", false},
		{"127.0.0.4", false},
		{"127.0.0.5", true},
		{"127.0.0.6", false},
		{"127.0.0.7", false},
		{"127.0.0.8", false},
	} {
		lookups, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		began := time.Now()
		if listed := blocklisted(lookups, resolver, []string{"first.example", "second.example"}, net.ParseIP(looked.peer)); listed != looked.listed {
			t.Errorf("blocklisted answered %v for %s", listed, looked.peer)
		}
		if waited := time.Since(began); waited > time.Second {
			t.Errorf("the lookups for %s took %v", looked.peer, waited)
		}
		cancel()
	}
}

func TestListedPeerIsRefused(t *testing.T) {
	address, data, encryption := start(t, fakeResolver{addresses: map[string][]net.IPAddr{"2.0.0.127.blocklist.example": {{IP: net.IPv4(127, 0, 0, 2)}}}})
	for _, dialed := range []struct {
		peer string
		code int
	}{{"127.0.0.2", 550}, {"127.0.0.3", 250}} {
		connected, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(dialed.peer)}}).Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer connected.Close()
		connection, err := client.NewClient(connected, encryption.ServerName)
		if err != nil {
			t.Fatal(err)
		}
		if err := connection.StartTLS(encryption); err != nil {
			t.Fatal(err)
		}
		if err := connection.Mail("sender@example.com"); (err == nil) != (dialed.code == 250) {
			t.Errorf("MAIL from %s got %v", dialed.peer, err)
		}
		// RSET ends the message that an accepted MAIL began, so the next MAIL begins another one.
		if err := connection.Reset(); err != nil {
			t.Fatal(err)
		}
		if code := send(t, connection, "sender@example.com", []string{"me@example.org"}, "From: someone@example.com\r\n\r\n"); code != dialed.code {
			t.Errorf("the server answered %d to %s", code, dialed.peer)
		}
	}
	if uids := storedUIDs(t, mailboxNamed(t, data, "INBOX")); len(uids) != 1 {
		t.Errorf("the mailbox holds the UIDs %v", uids)
	}
}

func TestAccepted(t *testing.T) {
	recipients := map[string]bool{"me@example.org": true, "example.net": true, "postmaster": true}
	for address, accepts := range map[string]bool{
		"me@example.org":     true,
		"ME@Example.Org":     true,
		"anyone@example.net": true,
		"Anyone@EXAMPLE.NET": true,
		"postmaster":         true,
		"other@example.org":  false,
		"me@sub.example.net": false,
		"example.net":        true,
		"example.org":        false,
		"":                   false,
	} {
		if accepted(recipients, address) != accepts {
			t.Errorf("accepted answered %v for %q", !accepts, address)
		}
	}
}

func TestSplitHeader(t *testing.T) {
	type field struct{ name, value, bytes string }
	for _, split := range []struct {
		message     string
		fields      []field
		afterHeader string
	}{
		{"From: a@example.com\r\nSUBJECT:\r\n\tfolded\r\n over three lines\r\n\r\nFrom: a body line\r\n",
			[]field{{"from", " a@example.com", "From: a@example.com\r\n"}, {"subject", "\tfolded over three lines", "SUBJECT:\r\n\tfolded\r\n over three lines\r\n"}},
			"\r\nFrom: a body line\r\n"},
		{"To : b@example.com\nNo colon\n\nbody", []field{{"to", " b@example.com", "To : b@example.com\n"}, {"no colon", "", "No colon\n"}}, "\nbody"},
		{"Subject: an unfinished line", []field{{"subject", " an unfinished line", "Subject: an unfinished line"}}, ""},
		{"\r\nA body alone.\r\n", nil, "\r\nA body alone.\r\n"},
		{"", nil, ""},
	} {
		var fields []field
		returned, afterHeader, _ := splitHeader([]byte(split.message))
		for _, found := range returned {
			fields = append(fields, field{found.name, found.value, string(found.bytes)})
		}
		if !slices.Equal(fields, split.fields) || string(afterHeader) != split.afterHeader {
			t.Errorf("splitHeader returned %q and %q for %q", fields, afterHeader, split.message)
		}
	}
}

func TestFromAddress(t *testing.T) {
	for header, address := range map[string]string{
		"From: a@example.com\r\n":                                    "a@example.com",
		"To: b@example.com\r\nFROM: Someone\r\n <A@Example.com>\r\n": "A@Example.com",
		"From: a@example.com, b@example.com\r\n":                     "",
		"From: a@example.com\r\nFrom: a@example.com\r\n":             "",
		"From: a@example.com\r\nFrom: unreadable\r\n":                "",
		"From: unreadable\r\n":                                       "",
		"Sender: a@example.com\r\n":                                  "",
	} {
		fields, _, _ := splitHeader([]byte(header))
		if from, found := fromAddress(fields); from != address || found != (address != "") {
			t.Errorf("fromAddress returned %q, %v for %q", from, found, header)
		}
	}
}
