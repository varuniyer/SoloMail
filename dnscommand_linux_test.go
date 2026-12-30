package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	dns01certificates "DNS-01-certificates"
	"DNS-01-certificates/desecfake"
)

// TestMain runs the solomail command in a process that carries SOLOMAIL_TEST_RUNS_THE_COMMAND in its
// environment, and the tests otherwise.
func TestMain(testMain *testing.M) {
	if os.Getenv("SOLOMAIL_TEST_RUNS_THE_COMMAND") != "" {
		main()
		return
	}
	os.Exit(testMain.Run())
}

// dnsArguments returns the arguments of "solomail dns" for mail.example.org, example.org, and
// example.net with the server at 127.0.0.1, and the DKIM record of the key that it writes to a file.
func dnsArguments(t *testing.T, managementClient dns01certificates.DeSEC) (arguments []string, dkimRecord string) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "dkim-public-key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"-hostname", "mail.example.org", "-domains", "example.org,example.net", "-address", "127.0.0.1", "-spf", "v=spf1 include:spf.example.com -all",
		"-dkim-selector", "selector", "-dkim-public-key", keyFile, "-desec-api", managementClient.APIURL}, "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)
}

// runDNS runs the command in the test's process with the management secret typed at a
// pseudo-terminal, and returns what the command printed to its output.
func runDNS(t *testing.T, managementClient dns01certificates.DeSEC, arguments []string) (string, error) {
	terminal, person := openTerminal(t)
	if _, err := person.WriteString(managementClient.Secret + "\n"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := dnsCommand(context.Background(), arguments, terminal, &output, managementClient.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs)
	return output.String(), err
}

// records returns the records of the RRset in the fake account, with each TXT record as its text.
func records(account *desecfake.Account, zone, subname, rrsetType string) []string {
	var found []string
	for _, rrset := range account.Zones[zone] {
		if rrset.Subname == subname && rrset.Type == rrsetType {
			for _, record := range rrset.Records {
				if rrsetType == "TXT" {
					record = dns01certificates.TXTContent(record)
				}
				found = append(found, record)
			}
		}
	}
	slices.Sort(found)
	return found
}

func TestDNSCommandWritesTheRecordsAndCreatesTheServersToken(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	// The TXT RRset of example.org holds another service's record and an SPF record of an earlier setup.
	account.Zones["example.org"] = []dns01certificates.RRset{{Subname: "", Type: "TXT", TTL: 7200, Records: []string{`"verification-of-a-service=1"`, `"v=spf1 -all"`}}}
	arguments, dkimRecord := dnsArguments(t, managementClient)
	printed, err := runDNS(t, managementClient, arguments)
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := policyOfFlags("enforce", "mail.example.org", 604800)
	for _, zone := range []string{"example.org", "example.net"} {
		spf := []string{"v=spf1 include:spf.example.com -all"}
		if zone == "example.org" {
			spf = append(spf, "verification-of-a-service=1")
		}
		for _, want := range []struct {
			subname, rrsetType string
			records            []string
		}{
			{"", "MX", []string{"10 mail.example.org."}},
			{"", "TXT", spf},
			{"selector._domainkey", "TXT", []string{dkimRecord}},
			{"_mta-sts", "TXT", []string{"v=STSv1; id=" + mtaSTSID(policy)}},
			{"mta-sts", "A", []string{"127.0.0.1"}},
			{"mta-sts", "CAA", []string{`0 issue "letsencrypt.org; validationmethods=http-01,tls-alpn-01"`}},
		} {
			if got := records(account, zone, want.subname, want.rrsetType); !slices.Equal(got, want.records) {
				t.Errorf("%s %s of %s = %q", want.subname, want.rrsetType, zone, got)
			}
		}
	}
	if got := records(account, "example.org", "mail", "CAA"); !slices.Equal(got, []string{`0 issue "letsencrypt.org; validationmethods=dns-01"`}) {
		t.Errorf("CAA of mail.example.org = %q", got)
	}

	// The run's token came with max_age and its default policy first, wrote both zones, and is gone.
	if len(account.Deleted) != 1 || account.Deleted[0].Name != runTokenName || *account.Deleted[0].MaxAge != "04:00:00" || account.Deleted[0].Policies[0].PermWrite ||
		len(account.Deleted[0].Policies) != 14 {
		t.Fatalf("deleted tokens = %+v", account.Deleted)
	}
	writes := 0
	for _, change := range account.Changes {
		if strings.HasPrefix(change, "PATCH ") {
			writes++
			if !strings.HasSuffix(change, " under "+runTokenName) {
				t.Errorf("a write came under another token than the run's: %s", change)
			}
		}
	}
	if writes != 2 || len(account.Tokens) != 2 {
		t.Errorf("the run made %d writes and left %d tokens", writes, len(account.Tokens))
	}

	// The server's token writes its two RRsets from the server's address and no other RRset.
	server := dns01certificates.DeSEC{APIURL: managementClient.APIURL, Secret: strings.TrimSuffix(printed, "\n"), Client: managementClient.Client}
	if created := account.Tokens[1]; created.Secret != server.Secret || created.Name != "solomail mail.example.org" || !slices.Equal(created.AllowedSubnets, []string{"127.0.0.1/32"}) ||
		created.MaxAge != nil || len(created.Policies) != 3 || created.Policies[0].PermWrite {
		t.Fatalf("the server's token = %+v, and the command printed %q", created, printed)
	}
	ctx := context.Background()
	if err := server.Write(ctx, "example.org", []dns01certificates.RRset{{Subname: "_acme-challenge.mail", Type: "TXT", TTL: dns01certificates.RecordTTL, Records: []string{`"a challenge"`}}, {Subname: "_25._tcp.mail", Type: "TLSA", TTL: dns01certificates.RecordTTL, Records: []string{"3 1 1 00"}}}); err != nil {
		t.Error(err)
	}
	for _, refused := range []dns01certificates.RRset{{Subname: "mail", Type: "CAA", TTL: dns01certificates.RecordTTL, Records: []string{`0 issue ";"`}}, {Subname: "", Type: "MX", TTL: dns01certificates.RecordTTL, Records: []string{"10 mail.example.com."}}, {Subname: "_acme-challenge.mta-sts", Type: "TXT", TTL: dns01certificates.RecordTTL, Records: []string{`"a challenge"`}}} {
		if err := server.Write(ctx, "example.org", []dns01certificates.RRset{refused}); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("the server's token wrote %v: %v", refused, err)
		}
	}

	// A second run with the same flags changes nothing and prints nothing.
	account.Changes = nil
	printed, err = runDNS(t, managementClient, arguments)
	if err != nil || printed != "" || len(account.Changes) != 0 {
		t.Errorf("the second run printed %q and made the changes %v, %v", printed, account.Changes, err)
	}
}

func TestDNSCommandWritesOnlyWhatAChangedFlagChanges(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	arguments, _ := dnsArguments(t, managementClient)
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	account.Changes, account.Deleted = nil, nil
	// A new max_age changes the policy and so the id in each domain's _mta-sts record.
	printed, err := runDNS(t, managementClient, append(arguments, "-mta-sts-max-age", "86400"))
	if err != nil || printed != "" {
		t.Fatalf("the run printed %q, %v", printed, err)
	}
	policy, _ := policyOfFlags("enforce", "mail.example.org", 86400)
	if got := records(account, "example.net", "_mta-sts", "TXT"); !slices.Equal(got, []string{"v=STSv1; id=" + mtaSTSID(policy)}) {
		t.Errorf("_mta-sts TXT of example.net = %q", got)
	}
	if len(account.Deleted) != 1 || len(account.Deleted[0].Policies) != 3 || *account.Deleted[0].Policies[1].Subname != "_mta-sts" || *account.Deleted[0].Policies[2].Type != "TXT" {
		t.Errorf("the run's token = %+v", account.Deleted)
	}

	// A new address changes each mta-sts address record and the server's token, which the run replaces.
	account.Changes, account.Deleted = nil, nil
	printed, err = runDNS(t, managementClient, append(arguments, "-mta-sts-max-age", "86400", "-address", "2001:db8::1"))
	if err != nil || printed != "secret-of-token-"+strconv.Itoa(account.TokensCreated)+"\n" {
		t.Fatalf("the run printed %q, %v", printed, err)
	}
	if got := records(account, "example.org", "mta-sts", "AAAA"); !slices.Equal(got, []string{"2001:db8::1"}) || records(account, "example.org", "mta-sts", "A") != nil {
		t.Errorf("mta-sts AAAA of example.org = %q, A = %q", got, records(account, "example.org", "mta-sts", "A"))
	}
	// The run deletes the server's earlier token before it returns, and its own token as it returns.
	if len(account.Deleted) != 2 || account.Deleted[0].Name != "solomail mail.example.org" || len(account.Tokens) != 2 || !slices.Equal(account.Tokens[1].AllowedSubnets, []string{"2001:db8::1/128"}) {
		t.Errorf("deleted = %+v, tokens = %+v", account.Deleted, account.Tokens)
	}
}

func TestDNSCommandWritesTheOpenPGPKeyRecordsOnlyWithAKey(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	arguments, _ := dnsArguments(t, managementClient)
	keyFile := filepath.Join(t.TempDir(), "public.pgp")
	// The byte starts a Public-Key packet.
	if err := os.WriteFile(keyFile, []byte{0xc6}, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, run := range [][]string{append(slices.Clip(arguments), "-pgp-public-key", keyFile), arguments} {
		if _, err := runDNS(t, managementClient, run); err != nil {
			t.Fatal(err)
		}
		// The second run has no key, and the records of the first stay.
		address, caa := records(account, "example.org", "openpgpkey", "A"), records(account, "example.org", "openpgpkey", "CAA")
		if !slices.Equal(address, []string{"127.0.0.1"}) || !slices.Equal(caa, records(account, "example.org", "mta-sts", "CAA")) || records(account, "example.net", "openpgpkey", "A") != nil {
			t.Errorf("after %v: openpgpkey of example.org = %q and %q", run, address, caa)
		}
	}
	if err := os.WriteFile(keyFile, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runDNS(t, managementClient, append(arguments, "-pgp-public-key", keyFile)); err == nil {
		t.Error("the command took an armored key")
	}
}

func TestDNSCommandDeletesATokenThatAKilledRunLeft(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	arguments, _ := dnsArguments(t, managementClient)
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	left, err := managementClient.CreateToken(context.Background(), dns01certificates.Token{Name: runTokenName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	account.Changes = nil
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	if want := []string{"DELETE /api/v1/auth/tokens/" + left.ID + "/ under management"}; !slices.Equal(account.Changes, want) {
		t.Errorf("changes = %v", account.Changes)
	}
}

func TestDNSCommandRefusesStandardInputOtherThanATerminal(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	arguments, _ := dnsArguments(t, managementClient)
	reading, writing, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reading.Close()
	writing.WriteString(managementClient.Secret + "\n")
	writing.Close()
	if err := dnsCommand(context.Background(), arguments, reading, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("dnsCommand with a pipe as its terminal: %v", err)
	}
	if len(account.Changes) != 0 {
		t.Errorf("changes = %v", account.Changes)
	}
	if err := dnsCommand(context.Background(), append(arguments, "-address", "an-address"), reading, &bytes.Buffer{}, nil); err == nil {
		t.Error("dnsCommand read a secret for a refused flag")
	}
}

// startDNSProcess starts "solomail dns" in a process of its own whose standard input is a
// pseudo-terminal, and returns the process, the person's side, and the directory that it runs in.
func startDNSProcess(t *testing.T, account *desecfake.Account, managementClient dns01certificates.DeSEC) (*exec.Cmd, *os.File, string) {
	arguments, _ := dnsArguments(t, managementClient)
	directory := t.TempDir()
	// SSL_CERT_FILE names the roots that Go trusts, so the process verifies the fake's certificate.
	connection, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(managementClient.APIURL, "https://"), "/api/v1"), managementClient.Client.Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: connection.ConnectionState().PeerCertificates[0].Raw})
	if err := os.WriteFile(filepath.Join(directory, "roots.pem"), roots, 0o600); err != nil {
		t.Fatal(err)
	}
	terminal, person := openTerminal(t)
	command := exec.Command(os.Args[0], append([]string{"dns"}, arguments...)...)
	command.Dir, command.Stdin = directory, terminal
	command.Env = append(os.Environ(), "SOLOMAIL_TEST_RUNS_THE_COMMAND=1", "SSL_CERT_FILE="+filepath.Join(directory, "roots.pem"))
	return command, person, directory
}

func TestDNSCommandKeepsItsSecretsInMemoryAndDeletesItsTokenOnASignal(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	command, person, directory := startDNSProcess(t, account, managementClient)
	// The fake holds the run's first write, so the process waits there with both secrets in its memory.
	reached, release := make(chan struct{}), make(chan struct{})
	account.Before = func(request *http.Request) {
		if request.Method == http.MethodPatch {
			close(reached)
			<-release
		}
	}
	defer close(release)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := person.WriteString(managementClient.Secret + "\n"); err != nil {
		t.Fatal(err)
	}
	<-reached
	account.StateMutex.Lock()
	run := account.Tokens[len(account.Tokens)-1]
	account.StateMutex.Unlock()
	if run.Name != runTokenName {
		t.Fatalf("the newest token is %q", run.Name)
	}
	holdsSecret := func(content []byte) bool {
		return bytes.Contains(content, []byte(managementClient.Secret)) || bytes.Contains(content, []byte(run.Secret))
	}
	for _, name := range []string{"cmdline", "environ"} {
		content, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(command.Process.Pid), name))
		if err != nil || holdsSecret(content) {
			t.Errorf("the process's %s holds a secret, or the test failed to read it: %v", name, err)
		}
	}
	filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if content, _ := os.ReadFile(path); !entry.IsDir() && holdsSecret(content) {
			t.Errorf("%s holds a secret", path)
		}
		return nil
	})

	if err := command.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err == nil {
		t.Error("the process succeeded after SIGINT")
	}
	account.StateMutex.Lock()
	defer account.StateMutex.Unlock()
	if len(account.Tokens) != 1 || len(account.Deleted) != 1 || account.Deleted[0] != run {
		t.Errorf("tokens = %+v, deleted = %+v", account.Tokens, account.Deleted)
	}
}

func TestDNSCommandTurnsTheEchoOnAgainOnASignal(t *testing.T) {
	account, managementClient := desecfake.Start(t)
	command, person, _ := startDNSProcess(t, account, managementClient)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	awaitSilence(t, person)
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err == nil {
		t.Error("the process succeeded after SIGTERM")
	}
	if !terminalEchoes(t, person) || len(account.Changes) != 0 {
		t.Errorf("the echo is on: %v, changes = %v", terminalEchoes(t, person), account.Changes)
	}
}

func TestDNSCommandPublishesDKIMKeysThatVerifyASignature(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{rsaKey, ed25519Key} {
		account, managementClient := desecfake.Start(t)
		arguments, _ := dnsArguments(t, managementClient)
		encoded, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		keyFile := filepath.Join(t.TempDir(), "dkim-public-key.pem")
		if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runDNS(t, managementClient, append(arguments, "-dkim-public-key", keyFile)); err != nil {
			t.Fatal(err)
		}
		// The verifier reads the key from the record that the fake account holds for the selector.
		fields, afterHeader, _ := splitHeader([]byte("From: me@example.org\r\nSubject: a signed message\r\n\r\nA line of text.\r\n"))
		signature, err := dkimSigner{"example.org", "selector", key}.signatureField(fields, afterHeader, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		signatureFields, _, _ := splitHeader([]byte(signature))
		lookup := func(name string) ([]string, error) {
			if name != "selector._domainkey.example.org" {
				t.Errorf("the verifier looked up %s", name)
			}
			return records(account, "example.org", "selector._domainkey", "TXT"), nil
		}
		if verifications := verifyDKIM(lookup, append(signatureFields, fields...), afterHeader, time.Now()); len(verifications) != 1 || verifications[0].result != "pass" {
			t.Errorf("verifyDKIM under the published %T = %+v", key.Public(), verifications)
		}
	}
}
