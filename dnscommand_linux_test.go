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
	"fmt"
	"io/fs"
	"log"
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
)

// TestMain runs the solomail command in a process that carries SOLOMAIL_TEST_RUNS_THE_COMMAND in its
// environment, a shell with job control under the argument "job-control-shell", and the tests otherwise.
func TestMain(testMain *testing.M) {
	// The shell runs "solomail hash" in a foreground process group of its own and writes the command's
	// process number and then the signal of each of its stops to its file 3.
	if len(os.Args) == 2 && os.Args[1] == "job-control-shell" {
		hashing, err := syscall.ForkExec(os.Args[0], []string{os.Args[0], "hash"}, &syscall.ProcAttr{
			Env: []string{"SOLOMAIL_TEST_RUNS_THE_COMMAND=1"}, Files: []uintptr{0, 1, 2}, Sys: &syscall.SysProcAttr{Foreground: true}})
		if err != nil {
			log.Fatal(err)
		}
		stops := os.NewFile(3, "stops")
		fmt.Fprintln(stops, hashing)
		for {
			var status syscall.WaitStatus
			if _, err := syscall.Wait4(hashing, &status, syscall.WUNTRACED, nil); err != nil {
				log.Fatal(err)
			}
			if !status.Stopped() {
				os.Exit(status.ExitStatus())
			}
			fmt.Fprintln(stops, int(status.StopSignal()))
		}
	}
	if os.Getenv("SOLOMAIL_TEST_RUNS_THE_COMMAND") != "" {
		main()
		return
	}
	os.Exit(testMain.Run())
}

// dnsArguments returns the arguments of "solomail dns" for mail.example.org, example.org, and
// example.net with the server at 127.0.0.1, and the DKIM record of the key that it writes to a file.
func dnsArguments(t *testing.T, managementClient desec) (arguments []string, dkimRecord string) {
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
		"-dkim-selector", "selector", "-dkim-public-key", keyFile, "-desec-api", managementClient.apiURL}, "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(public)
}

// runDNS runs the command in the test's process with the management secret typed at a
// pseudo-terminal, and returns what the command printed to its output.
func runDNS(t *testing.T, managementClient desec, arguments []string) (string, error) {
	terminal, person := openTerminal(t)
	if _, err := person.WriteString(managementClient.token + "\n"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := dnsCommand(context.Background(), arguments, terminal, &output, managementClient.client.Transport.(*http.Transport).TLSClientConfig.RootCAs)
	return output.String(), err
}

// records returns the records of the RRset in the fake account, with each TXT record as its text.
func records(account *fakeDesec, zone, subname, rrsetType string) []string {
	var found []string
	for _, rrset := range account.zones[zone] {
		if rrset.Subname == subname && rrset.Type == rrsetType {
			for _, record := range rrset.Records {
				if rrsetType == "TXT" {
					record = txtContent(record)
				}
				found = append(found, record)
			}
		}
	}
	slices.Sort(found)
	return found
}

func TestDNSCommandWritesTheRecordsAndCreatesTheServersToken(t *testing.T) {
	account, managementClient := startDesec(t)
	// The TXT RRset of example.org holds another service's record and an SPF record of an earlier setup.
	account.zones["example.org"] = []desecRRset{{"", "TXT", 7200, []string{`"verification-of-a-service=1"`, `"v=spf1 -all"`}}}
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
	if len(account.removed) != 1 || account.removed[0].Name != runTokenName || *account.removed[0].MaxAge != "04:00:00" || account.removed[0].policies[0].PermWrite ||
		len(account.removed[0].policies) != 14 {
		t.Fatalf("removed tokens = %+v", account.removed)
	}
	writes := 0
	for _, change := range account.changes {
		if strings.HasPrefix(change, "PATCH ") {
			writes++
			if !strings.HasSuffix(change, " under "+runTokenName) {
				t.Errorf("a write came under another token than the run's: %s", change)
			}
		}
	}
	if writes != 2 || len(account.tokens) != 2 {
		t.Errorf("the run made %d writes and left %d tokens", writes, len(account.tokens))
	}

	// The server's token writes its two RRsets from the server's address and no other RRset.
	server := desec{managementClient.apiURL, strings.TrimSuffix(printed, "\n"), managementClient.client}
	if created := account.tokens[1]; created.Secret != server.token || created.Name != "solomail mail.example.org" || !slices.Equal(created.AllowedSubnets, []string{"127.0.0.1/32"}) ||
		created.MaxAge != nil || len(created.policies) != 3 || created.policies[0].PermWrite {
		t.Fatalf("the server's token = %+v, and the command printed %q", created, printed)
	}
	ctx := context.Background()
	if err := server.write(ctx, "example.org", []desecRRset{{"_acme-challenge.mail", "TXT", recordTTL, []string{`"a challenge"`}}, {"_25._tcp.mail", "TLSA", recordTTL, []string{"3 1 1 00"}}}); err != nil {
		t.Error(err)
	}
	for _, refused := range []desecRRset{{"mail", "CAA", recordTTL, []string{`0 issue ";"`}}, {"", "MX", recordTTL, []string{"10 mail.example.com."}}, {"_acme-challenge.mta-sts", "TXT", recordTTL, []string{`"a challenge"`}}} {
		if err := server.write(ctx, "example.org", []desecRRset{refused}); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("the server's token wrote %v: %v", refused, err)
		}
	}

	// A second run with the same flags changes nothing and prints nothing.
	account.changes = nil
	printed, err = runDNS(t, managementClient, arguments)
	if err != nil || printed != "" || len(account.changes) != 0 {
		t.Errorf("the second run printed %q and made the changes %v, %v", printed, account.changes, err)
	}
}

func TestDNSCommandWritesOnlyWhatAChangedFlagChanges(t *testing.T) {
	account, managementClient := startDesec(t)
	arguments, _ := dnsArguments(t, managementClient)
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	account.changes, account.removed = nil, nil
	// A new max_age changes the policy and so the id in each domain's _mta-sts record.
	printed, err := runDNS(t, managementClient, append(arguments, "-mta-sts-max-age", "86400"))
	if err != nil || printed != "" {
		t.Fatalf("the run printed %q, %v", printed, err)
	}
	policy, _ := policyOfFlags("enforce", "mail.example.org", 86400)
	if got := records(account, "example.net", "_mta-sts", "TXT"); !slices.Equal(got, []string{"v=STSv1; id=" + mtaSTSID(policy)}) {
		t.Errorf("_mta-sts TXT of example.net = %q", got)
	}
	if len(account.removed) != 1 || len(account.removed[0].policies) != 3 || *account.removed[0].policies[1].Subname != "_mta-sts" || *account.removed[0].policies[2].Type != "TXT" {
		t.Errorf("the run's token = %+v", account.removed)
	}

	// A new address changes each mta-sts address record and the server's token, which the run replaces.
	account.changes, account.removed = nil, nil
	printed, err = runDNS(t, managementClient, append(arguments, "-mta-sts-max-age", "86400", "-address", "2001:db8::1"))
	if err != nil || printed != "secret-of-token-"+strconv.Itoa(account.tokensCreated)+"\n" {
		t.Fatalf("the run printed %q, %v", printed, err)
	}
	if got := records(account, "example.org", "mta-sts", "AAAA"); !slices.Equal(got, []string{"2001:db8::1"}) || records(account, "example.org", "mta-sts", "A") != nil {
		t.Errorf("mta-sts AAAA of example.org = %q, A = %q", got, records(account, "example.org", "mta-sts", "A"))
	}
	// The run deletes the server's earlier token before it returns, and its own token as it returns.
	if len(account.removed) != 2 || account.removed[0].Name != "solomail mail.example.org" || len(account.tokens) != 2 || !slices.Equal(account.tokens[1].AllowedSubnets, []string{"2001:db8::1/128"}) {
		t.Errorf("removed = %+v, tokens = %+v", account.removed, account.tokens)
	}
}

func TestDNSCommandWritesTheOpenPGPKeyRecordsOnlyWithAKey(t *testing.T) {
	account, managementClient := startDesec(t)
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
	account, managementClient := startDesec(t)
	arguments, _ := dnsArguments(t, managementClient)
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	left, err := managementClient.createToken(context.Background(), desecToken{Name: runTokenName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	account.changes = nil
	if _, err := runDNS(t, managementClient, arguments); err != nil {
		t.Fatal(err)
	}
	if want := []string{"DELETE /api/v1/auth/tokens/" + left.ID + "/ under management"}; !slices.Equal(account.changes, want) {
		t.Errorf("changes = %v", account.changes)
	}
}

func TestDNSCommandRefusesStandardInputOtherThanATerminal(t *testing.T) {
	account, managementClient := startDesec(t)
	arguments, _ := dnsArguments(t, managementClient)
	reading, writing, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reading.Close()
	writing.WriteString(managementClient.token + "\n")
	writing.Close()
	if err := dnsCommand(context.Background(), arguments, reading, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("dnsCommand with a pipe as its terminal: %v", err)
	}
	if len(account.changes) != 0 {
		t.Errorf("changes = %v", account.changes)
	}
	if err := dnsCommand(context.Background(), append(arguments, "-address", "an-address"), reading, &bytes.Buffer{}, nil); err == nil {
		t.Error("dnsCommand read a secret for a refused flag")
	}
}

// startDNSProcess starts "solomail dns" in a process of its own whose standard input is a
// pseudo-terminal, and returns the process, the person's side, and the directory that it runs in.
func startDNSProcess(t *testing.T, account *fakeDesec, managementClient desec) (*exec.Cmd, *os.File, string) {
	arguments, _ := dnsArguments(t, managementClient)
	directory := t.TempDir()
	// SSL_CERT_FILE names the roots that Go trusts, so the process verifies the fake's certificate.
	connection, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(managementClient.apiURL, "https://"), "/api/v1"), managementClient.client.Transport.(*http.Transport).TLSClientConfig)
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
	account, managementClient := startDesec(t)
	command, person, directory := startDNSProcess(t, account, managementClient)
	// The fake holds the run's first write, so the process waits there with both secrets in its memory.
	reached, release := make(chan struct{}), make(chan struct{})
	account.before = func(request *http.Request) {
		if request.Method == http.MethodPatch {
			close(reached)
			<-release
		}
	}
	defer close(release)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := person.WriteString(managementClient.token + "\n"); err != nil {
		t.Fatal(err)
	}
	<-reached
	account.stateMutex.Lock()
	run := account.tokens[len(account.tokens)-1]
	account.stateMutex.Unlock()
	if run.Name != runTokenName {
		t.Fatalf("the newest token is %q", run.Name)
	}
	holdsSecret := func(content []byte) bool {
		return bytes.Contains(content, []byte(managementClient.token)) || bytes.Contains(content, []byte(run.Secret))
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
	account.stateMutex.Lock()
	defer account.stateMutex.Unlock()
	if len(account.tokens) != 1 || len(account.removed) != 1 || account.removed[0] != run {
		t.Errorf("tokens = %+v, removed = %+v", account.tokens, account.removed)
	}
}

func TestDNSCommandTurnsTheEchoOnAgainOnASignal(t *testing.T) {
	account, managementClient := startDesec(t)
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
	if !terminalEchoes(t, person) || len(account.changes) != 0 {
		t.Errorf("the echo is on: %v, changes = %v", terminalEchoes(t, person), account.changes)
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
		account, managementClient := startDesec(t)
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

func TestTXTRecordsKeepTheirText(t *testing.T) {
	for _, text := range []string{"", "v=spf1 -all", `a quote " and a backslash \ in a text`, strings.Repeat("a", 255), strings.Repeat("b", 600)} {
		record := txtRecord(text)
		for _, quoted := range strings.Split(record, `" "`) {
			if len(strings.Trim(quoted, `"`)) > 255+2 {
				t.Errorf("txtRecord wrote a string of %d bytes", len(quoted))
			}
		}
		if txtContent(record) != text {
			t.Errorf("txtContent(txtRecord(%q)) = %q", text, txtContent(record))
		}
	}
	// deSEC's documentation writes a byte as a backslash and three decimal digits.
	if got := txtContent(`"a\013b" "c\"d"`); got != "a\rb"+`c"d` {
		t.Errorf("txtContent = %q", got)
	}
}
