package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dns01certificates "DNS-01-certificates"
	"DNS-01-certificates/desecfake"
)

// TestPebble runs the solomail binary against Pebble and Pebble's challenge test server with the
// files that client-tests/pebble.go puts into the directory that SOLOMAIL_PEBBLE names.
func TestPebble(t *testing.T) {
	files := os.Getenv("SOLOMAIL_PEBBLE")
	if files == "" {
		t.Skip("go run ./client-tests pebble runs this test")
	}
	work := t.TempDir()
	write := func(name string, content []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(work, name)
	}
	// run starts the program and returns it with what it has written so far, which a failed test logs.
	run := func(environment []string, program string, arguments ...string) (*exec.Cmd, func() string) {
		t.Helper()
		var outputMutex sync.Mutex
		var output bytes.Buffer
		reader, writer := io.Pipe()
		go func() {
			for chunk := make([]byte, 4096); ; {
				length, err := reader.Read(chunk)
				outputMutex.Lock()
				output.Write(chunk[:length])
				outputMutex.Unlock()
				if err != nil {
					return
				}
			}
		}()
		command := exec.Command(program, arguments...)
		command.Dir, command.Env, command.Stdout, command.Stderr = work, append(os.Environ(), environment...), writer, writer
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		outputSoFar := func() string {
			outputMutex.Lock()
			defer outputMutex.Unlock()
			return output.String()
		}
		t.Cleanup(func() {
			command.Process.Kill()
			command.Wait()
			if t.Failed() {
				t.Logf("%s wrote:\n%s", filepath.Base(program), outputSoFar())
			}
		})
		return command, outputSoFar
	}
	// await runs the check every 100 milliseconds until it returns true, for at most the time.
	await := func(limit time.Duration, awaited string, check func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); !check(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s did not happen within %v", awaited, limit)
			}
		}
	}

	// The fake deSEC account's name servers answer the test's lookups, and each write of a
	// challenge's TXT RRset reaches Pebble's challenge test server before deSEC's answer.
	account, managementClient := desecfake.Start(t)
	desecfake.ServeDNS(t, account, "127.0.0.1:53")
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var withholding atomic.Bool
	account.Before = func(request *http.Request) {
		var rrsets []dns01certificates.RRset
		body, _ := io.ReadAll(request.Body)
		request.Body = io.NopCloser(bytes.NewReader(body))
		if request.Method != http.MethodPatch || json.Unmarshal(body, &rrsets) != nil {
			return
		}
		for _, rrset := range rrsets {
			path, challenge := "/clear-txt", map[string]string{"host": rrset.Subname + ".example.org."}
			if len(rrset.Records) > 0 {
				path, challenge["value"] = "/set-txt", dns01certificates.TXTContent(rrset.Records[0])
			}
			encoded, _ := json.Marshal(challenge)
			if rrset.Type != "TXT" || withholding.Load() && path == "/set-txt" {
				continue
			}
			response, err := http.Post("http://127.0.0.1:8055"+path, "application/json", bytes.NewReader(encoded))
			if err != nil || response.StatusCode != http.StatusOK {
				t.Errorf("the challenge test server answered %s with %v, %v", path, response, err)
			}
		}
	}
	serverToken, err := managementClient.CreateToken(t.Context(), dns01certificates.Token{Name: "the server's token", AllowedSubnets: []string{"127.0.0.1/32"}},
		[][3]string{{"example.org", "_acme-challenge.mail", "TXT"}, {"example.org", "_25._tcp.mail", "TLSA"}})
	if err != nil {
		t.Fatal(err)
	}
	account.StateMutex.Lock()
	account.Changes = nil
	account.StateMutex.Unlock()

	// Pebble issues each certificate for 60 seconds, validates each order's names anew, and
	// validates tls-alpn-01 on the port of solomail's MTA-STS listener.
	run(nil, filepath.Join(files, "pebble-challtestsrv"), "-http01", "", "-https01", "", "-doh", "", "-tlsalpn01", "", "-dnsserver", "127.0.0.1:8053", "-management", "127.0.0.1:8055", "-defaultIPv6", "")
	run([]string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0"}, filepath.Join(files, "pebble"), "-dnsserver", "127.0.0.1:8053", "-config", write("pebble.json", []byte(`{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"certificate": "`+files+`/pebble-certificate.pem", "privateKey": "`+files+`/pebble-key.pem", "httpPort": 5002, "tlsPort": 5001,
		"keyAlgorithm": "ecdsa", "retryAfter": {"authz": 1, "order": 1}, "profiles": {"default": {"description": "60 seconds", "validityPeriod": 60}}}}`)))
	pebbleAuthority, err := os.ReadFile(filepath.Join(files, "pebble-authority.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var issuer []byte
	await(30*time.Second, "Pebble's start", func() bool {
		authorities := x509.NewCertPool()
		authorities.AppendCertsFromPEM(pebbleAuthority)
		response, err := dns01certificates.HTTPSClient(authorities).Get("https://127.0.0.1:15000/roots/0")
		if err != nil {
			return false
		}
		defer response.Body.Close()
		issuer, err = io.ReadAll(response.Body)
		return err == nil && response.StatusCode == http.StatusOK
	})
	issuers := x509.NewCertPool()
	issuers.AppendCertsFromPEM(issuer)

	// solomail trusts the listeners of the fake deSEC and of Pebble through SSL_CERT_FILE.
	connection, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(managementClient.APIURL, "https://"), "/api/v1"), managementClient.Client.Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	trusted := write("trusted.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: connection.ConnectionState().PeerCertificates[0].Raw}), pebbleAuthority...))
	connection.Close()
	data := filepath.Join(work, "data")
	serve := func() (*exec.Cmd, func() string) {
		return run([]string{"SSL_CERT_FILE=" + trusted}, filepath.Join(files, "solomail"), "-data-directory", data, "-hostname", "mail.example.org", "-recipients", "me@example.org",
			"-user", "me", "-password-hash", filepath.Join(files, "password-hash"), "-relay", "localhost:1", "-relay-user", "unused", "-relay-password", write("relay-password", []byte("unused")),
			"-dkim-domain", "example.org", "-dkim-selector", "selector", "-dkim-key", filepath.Join(files, "dkim-key.pem"),
			"-listen", "127.0.0.1:2525", "-submission-listen", "127.0.0.1:4650", "-imap-listen", "127.0.0.1:9930", "-mta-sts-tls-listen", "127.0.0.1:5001", "-mta-sts-domains", "example.org,example.net",
			"-desec-token", write("desec-token", []byte(serverToken.Secret+"\n")), "-desec-api", managementClient.APIURL, "-acme-directory", "https://127.0.0.1:14000/dir")
	}

	// verified returns the certificate of the handshake's state, which Pebble must have issued
	// for the name. The certificate's own first second is the time of the check.
	verified := func(state tls.ConnectionState, name string) *x509.Certificate {
		t.Helper()
		leaf, intermediates := state.PeerCertificates[0], x509.NewCertPool()
		for _, intermediate := range state.PeerCertificates[1:] {
			intermediates.AddCert(intermediate)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: issuers, Intermediates: intermediates, DNSName: name, CurrentTime: leaf.NotBefore.Add(time.Second)}); err != nil {
			t.Fatalf("the certificate for %s: %v", name, err)
		}
		return leaf
	}
	anyCertificate := &tls.Config{ServerName: "mail.example.org", InsecureSkipVerify: true}
	// servedCertificates returns the certificate that the listener of each protocol serves for the host name.
	servedCertificates := func() map[string]*x509.Certificate {
		t.Helper()
		certificates := map[string]*x509.Certificate{}
		for protocol, port := range map[string]string{"submission": "4650", "IMAP": "9930"} {
			connection, err := tls.Dial("tcp", "127.0.0.1:"+port, anyCertificate)
			if err != nil {
				t.Fatalf("%s: %v", protocol, err)
			}
			certificates[protocol] = verified(connection.ConnectionState(), "mail.example.org")
			connection.Close()
		}
		client, err := smtp.Dial("127.0.0.1:2525")
		if err == nil {
			err = client.StartTLS(anyCertificate)
		}
		if err != nil {
			t.Fatalf("SMTP: %v", err)
		}
		state, _ := client.TLSConnectionState()
		certificates["SMTP"] = verified(state, "mail.example.org")
		client.Close()
		return certificates
	}
	// policyCertificate returns the certificate of the MTA-STS listener for the name, after the
	// listener has answered the name's HTTPS request with the policy.
	policyCertificate := func(name string) *x509.Certificate {
		t.Helper()
		var state tls.ConnectionState
		client := &http.Client{Transport: &http.Transport{DialTLS: func(string, string) (net.Conn, error) {
			connection, err := tls.Dial("tcp", "127.0.0.1:5001", &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			if err == nil {
				state = connection.ConnectionState()
			}
			return connection, err
		}}}
		response, err := client.Get("https://" + name + "/.well-known/mta-sts.txt")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		policy, _ := io.ReadAll(response.Body)
		if string(policy) != "version: STSv1\r\nmode: enforce\r\nmx: mail.example.org\r\nmax_age: 604800\r\n" {
			t.Errorf("the policy at %s = %q", name, policy)
		}
		return verified(state, name)
	}
	tlsaRecords := func() []string {
		t.Helper()
		held, err := managementClient.RRsets(t.Context(), "example.org")
		if err != nil {
			t.Fatal(err)
		}
		for _, rrset := range held {
			if rrset.Subname == "_25._tcp.mail" && rrset.Type == "TLSA" {
				return rrset.Records
			}
		}
		return nil
	}
	// state returns the chains and the TLSA state that the data directory's two files hold.
	state := func() (stored struct {
		Chains map[string]string
		tlsaState
	}) {
		for name, value := range map[string]any{certificatesName: &stored, tlsaStateName: &stored.tlsaState} {
			content, err := os.ReadFile(filepath.Join(data, name))
			if err == nil {
				err = json.Unmarshal(content, value)
			}
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		return stored
	}

	// The first start finds the name without a TLSA RRset, so its key serves the host name at once
	// under the key's record.
	process, _ := serve()
	await(60*time.Second, "the first key's certificate", func() bool {
		connection, err := tls.Dial("tcp", "127.0.0.1:9930", anyCertificate)
		if err == nil {
			connection.Close()
		}
		return err == nil
	})
	if wait := time.Until(*state().KeyServedFrom); wait > 0 {
		t.Errorf("the first key serves after %v", wait)
	}
	firstKeyRecords := tlsaRecords()
	if len(firstKeyRecords) != 1 {
		t.Errorf("the TLSA RRset of the first key = %v", firstKeyRecords)
	}

	// A start without the state file makes a new key and publishes its TLSA record beside the
	// first key's record. The new key serves the host name an hour later.
	process.Process.Kill()
	process.Wait()
	if err := os.Remove(filepath.Join(data, certificatesName)); err != nil {
		t.Fatal(err)
	}
	process, _ = serve()
	await(60*time.Second, "the second key's certificates", func() bool { return len(state().Chains) == 2 && state().KeyServedFrom != nil })
	if wait := time.Until(*state().KeyServedFrom); wait < 59*time.Minute || wait > time.Hour {
		t.Errorf("the key serves after %v", wait)
	}
	if _, err := tls.Dial("tcp", "127.0.0.1:9930", anyCertificate); err == nil {
		t.Error("the key served the host name before its TLSA record's wait ended")
	}
	first := policyCertificate("mta-sts.example.org")
	if other := policyCertificate("mta-sts.example.net"); !other.Equal(first) {
		t.Errorf("the two names of the policy get the certificates %v and %v", first.SerialNumber, other.SerialNumber)
	}
	record := fmt.Sprintf("3 1 1 %x", sha256.Sum256(first.RawSubjectPublicKeyInfo))
	if held := tlsaRecords(); !slices.Equal(held, append(firstKeyRecords, record)) {
		t.Errorf("the TLSA RRset = %v, and the key's record is %s", held, record)
	}

	// A start after that hour, which the stored time stands for, serves the stored certificate
	// and makes the key's record the RRset's one record.
	process.Process.Kill()
	process.Wait()
	stored := state().tlsaState
	past := time.Now().Add(-time.Second)
	stored.KeyServedFrom = &past
	if err := saveJSON(filepath.Join(data, tlsaStateName), stored); err != nil {
		t.Fatal(err)
	}
	_, serverOutput := serve()
	await(10*time.Second, "the start after the hour", func() bool {
		connection, err := tls.Dial("tcp", "127.0.0.1:9930", anyCertificate)
		if err == nil {
			connection.Close()
		}
		return err == nil
	})
	onlyTheRecord := func() bool { return slices.Equal(tlsaRecords(), []string{record}) }
	// servedByEach returns the one certificate that each listener must serve for the host name,
	// for the key of the TLSA record.
	servedByEach := func() *x509.Certificate {
		t.Helper()
		certificates := servedCertificates()
		for protocol, certificate := range certificates {
			if !certificate.Equal(certificates["IMAP"]) || !bytes.Equal(certificate.RawSubjectPublicKeyInfo, first.RawSubjectPublicKeyInfo) || !onlyTheRecord() {
				t.Errorf("%s serves %v for the key %x under the TLSA RRset %v", protocol, certificate.SerialNumber, sha256.Sum256(certificate.RawSubjectPublicKeyInfo), tlsaRecords())
			}
		}
		return certificates["IMAP"]
	}
	await(10*time.Second, "the TLSA RRset's one record", onlyTheRecord)
	second := servedByEach()
	if !strings.Contains(state().Chains["mail.example.org"], string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Raw}))) {
		t.Error("the start after the hour serves another certificate than the stored one")
	}

	// The running server renews both certificates 40 seconds into their 60.
	await(60*time.Second, "the renewal", func() bool { return !servedCertificates()["IMAP"].Equal(second) })
	servedByEach()
	await(60*time.Second, "the renewal of the policy's certificate", func() bool { return !policyCertificate("mta-sts.example.org").Equal(first) })

	// A renewal whose challenge Pebble finds unanswered keeps the certificate, and the attempt a
	// minute later replaces it. Pebble takes one order in a hundred without a challenge, so the
	// test waits through three renewals for a failed one.
	withholding.Store(true)
	await(150*time.Second, "a failed renewal", func() bool {
		return strings.Contains(serverOutput(), "The certificate for mail.example.org stays as it is")
	})
	withholding.Store(false)
	kept := servedByEach()
	if serverLog := serverOutput(); !strings.Contains(serverLog[strings.LastIndex(serverLog, "new certificate for mail.example.org"):], "stays as it is") ||
		!strings.Contains(state().Chains["mail.example.org"], string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kept.Raw}))) {
		t.Errorf("after the failed renewal, the server serves %v, and it wrote:\n%s", kept.SerialNumber, serverLog)
	}
	await(90*time.Second, "the renewal after the failed one", func() bool { return !servedCertificates()["IMAP"].Equal(kept) })
	servedByEach()

	// Each of the server's changes at deSEC is a write of RRsets under the server's token.
	account.StateMutex.Lock()
	defer account.StateMutex.Unlock()
	for _, change := range account.Changes {
		if change != "PATCH /api/v1/domains/example.org/rrsets/ under the server's token" {
			t.Errorf("the server changed deSEC with %q", change)
		}
	}
}
