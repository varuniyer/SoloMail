package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	client "net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pbkdf2passwords "PBKDF2-passwords"
)

// inheritingCommand returns a solomail process that inherits the files as descriptors 3 and on, with the
// arguments after those that a server requires, its data directory, and the settings of a TLS client.
func inheritingCommand(t *testing.T, files []*os.File, arguments ...string) (*exec.Cmd, string, *tls.Config) {
	directory := t.TempDir()
	certificate, trusted := testCertificate(t, net.IPv4(127, 0, 0, 1))
	_, dkimKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encodedDKIMKey, err := x509.MarshalPKCS8PrivateKey(dkimKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedCertificateKey, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := pbkdf2passwords.DollarFirst.Hash(typedPassword, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"certificate":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}),
		"certificate-key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedCertificateKey}),
		"dkim-key":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedDKIMKey}),
		"password-hash":   []byte(passwordHash + "\n"),
		"relay-password":  []byte("unused\n"),
	} {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data := filepath.Join(directory, "data")
	command := exec.Command(os.Args[0], append([]string{"-listen", "127.0.0.1:0", "-data-directory", data, "-hostname", serverName,
		"-recipients", "me@example.org", "-user", "me", "-password-hash", filepath.Join(directory, "password-hash"),
		"-certificate", filepath.Join(directory, "certificate"), "-certificate-key", filepath.Join(directory, "certificate-key"),
		"-dkim-domain", "example.org", "-dkim-selector", "selector", "-dkim-key", filepath.Join(directory, "dkim-key"),
		"-relay", "127.0.0.1:1", "-relay-user", "me@example.org", "-relay-password", filepath.Join(directory, "relay-password")}, arguments...)...)
	command.Env = append(os.Environ(), "SOLOMAIL_TEST_RUNS_THE_COMMAND=1")
	command.ExtraFiles = files
	return command, data, &tls.Config{RootCAs: trusted, ServerName: "127.0.0.1"}
}

// listeningFile returns a new listening socket of the network as a file, and the address that reaches
// it. The file is then the test's one descriptor of the socket.
func listeningFile(t *testing.T, network, address string) (*os.File, net.Addr) {
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if unixListener, overUnix := listener.(*net.UnixListener); overUnix {
		unixListener.SetUnlinkOnClose(false)
	}
	file, err := listener.(interface{ File() (*os.File, error) }).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file, listener.Addr()
}

// socketPath returns a path for a Unix socket in a new directory. t.TempDir names its directory after the
// test, which can pass the 107 bytes that a socket's path holds.
func socketPath(t *testing.T, name string) string {
	directory, err := os.MkdirTemp("", "socket")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return filepath.Join(directory, name)
}

func TestInheritedSocketsServeSubmissionAndIMAP(t *testing.T) {
	for name, served := range map[string]struct {
		network         string
		tlsEndedByProxy bool
	}{
		"Unix sockets behind a proxy":         {"unix", true},
		"loopback TCP sockets behind a proxy": {"tcp", true},
		"Unix sockets with TLS":               {"unix", false},
	} {
		t.Run(name, func(t *testing.T) {
			var files []*os.File
			var addresses []net.Addr
			for _, socketName := range []string{"submission", "imap"} {
				address := "127.0.0.1:0"
				if served.network == "unix" {
					address = socketPath(t, socketName)
				}
				file, listening := listeningFile(t, served.network, address)
				files, addresses = append(files, file), append(addresses, listening)
			}
			arguments := []string{"-submission-listen", "fd/3", "-imap-listen", "fd/4"}
			if served.tlsEndedByProxy {
				arguments = append(arguments, "-tls-ended-by-proxy")
			}
			command, data, encryption := inheritingCommand(t, files, arguments...)
			var logged bytes.Buffer
			command.Stderr = &logged
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				file.Close()
			}
			t.Cleanup(func() {
				command.Process.Kill()
				command.Wait()
				if t.Failed() {
					t.Logf("solomail logged %q", &logged)
				}
			})
			dial := func(address net.Addr) net.Conn {
				connection, err := net.Dial(address.Network(), address.String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { connection.Close() })
				connection.SetDeadline(time.Now().Add(20 * time.Second))
				if !served.tlsEndedByProxy {
					return tls.Client(connection, encryption)
				}
				return connection
			}

			// net/smtp's PLAIN login takes a connection without TLS only to the host name localhost.
			submitting, err := client.NewClient(dial(addresses[0]), "localhost")
			if err != nil {
				t.Fatal(err)
			}
			login := client.PlainAuth("", "me", typedPassword, "localhost")
			if !served.tlsEndedByProxy {
				// Over TLS that the client opened itself, net/smtp sees the encryption only in this server information.
				login = authentication{login}
			}
			if err := submitting.Auth(login); err != nil {
				t.Fatal(err)
			}
			message := "From: me@example.org\r\nSubject: over an inherited socket\r\n\r\nA line.\r\n"
			if code := send(t, submitting, "me@example.org", []string{"friend@example.com"}, message); code != 250 {
				t.Fatalf("the server answered %d", code)
			}
			queued, err := filepath.Glob(filepath.Join(data, queueName, "*.message"))
			if err != nil || len(queued) != 1 {
				t.Fatalf("the queue holds %v, %v", queued, err)
			}
			content, err := os.ReadFile(queued[0])
			protocol := "ESMTPSA; "
			if !served.tlsEndedByProxy {
				protocol = "ESMTPSA (TLS 1.3 "
			}
			if err != nil || !strings.HasPrefix(string(content), "Received: by "+serverName+" with "+protocol) {
				t.Errorf("the queued message begins with %q, %v", content, err)
			}

			reading := dial(addresses[1])
			replies := bufio.NewReader(reading)
			answered := func(command, start string) {
				if _, err := reading.Write([]byte(command)); err != nil {
					t.Fatal(err)
				}
				for {
					line, err := replies.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
					if strings.HasPrefix(line, start) {
						return
					}
				}
			}
			answered("", "* OK")
			answered("a LOGIN me wrong\r\n", "a NO")
			answered("b LOGIN me \""+typedPassword+"\"\r\n", "b OK")
			answered("c SELECT INBOX\r\n", "c OK")
		})
	}
}

func TestInheritedSocketServesSMTPBehindAProxy(t *testing.T) {
	smtpFile, listening := listeningFile(t, "tcp4", "0.0.0.0:0")
	command, _, _ := inheritingCommand(t, []*os.File{smtpFile}, "-tls-ended-by-proxy", "-listen", "fd/3",
		"-submission-listen", "127.0.0.1:0", "-imap-listen", "127.0.0.1:0")
	var logged bytes.Buffer
	command.Stderr = &logged
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	smtpFile.Close()
	t.Cleanup(func() {
		command.Process.Kill()
		command.Wait()
		if t.Failed() {
			t.Logf("solomail logged %q", &logged)
		}
	})
	connection, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(listening.(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(20 * time.Second))
	greeting, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil || !strings.HasPrefix(greeting, "220 ") {
		t.Errorf("the server greeted with %q, %v", greeting, err)
	}
}

func TestInheritedSocketServesThePolicyAndTheKey(t *testing.T) {
	for name, network := range map[string]string{"a Unix socket": "unix", "a TCP socket on every IPv4 address": "tcp4"} {
		t.Run(name, func(t *testing.T) {
			address := "0.0.0.0:0"
			if network == "unix" {
				address = socketPath(t, "mta-sts")
			}
			policyFile, listening := listeningFile(t, network, address)
			keyFile := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(keyFile, []byte("\xc6key"), 0o600); err != nil {
				t.Fatal(err)
			}
			command, _, _ := inheritingCommand(t, []*os.File{policyFile}, "-tls-ended-by-proxy", "-submission-listen", "127.0.0.1:0", "-imap-listen", "127.0.0.1:0",
				"-mta-sts-listen", "fd/3", "-pgp-public-key", keyFile)
			var logged bytes.Buffer
			command.Stderr = &logged
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			policyFile.Close()
			t.Cleanup(func() {
				command.Process.Kill()
				command.Wait()
				if t.Failed() {
					t.Logf("solomail logged %q", &logged)
				}
			})
			reached := listening.String()
			if overTCP, isTCP := listening.(*net.TCPAddr); isTCP {
				reached = net.JoinHostPort("127.0.0.1", strconv.Itoa(overTCP.Port))
			}
			// A web server that proxies the listener connects to the socket and sends the name of the policy's domain as the host.
			proxy := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, listening.Network(), reached)
			}}}
			for path, want := range map[string]string{
				"/.well-known/mta-sts.txt": "version: STSv1\r\nmode: enforce\r\nmx: " + serverName + "\r\nmax_age: 604800\r\n",
				"/.well-known/openpgpkey/example.net/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q": "\xc6key",
			} {
				response, err := proxy.Get("http://mta-sts.example.net" + path)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				if response.StatusCode != http.StatusOK || string(body) != want {
					t.Errorf("%s = %d, %q", path, response.StatusCode, body)
				}
			}
		})
	}
}

// authentication makes an SMTP login see a connection as encrypted, which it is below the client.
type authentication struct{ client.Auth }

func (login authentication) Start(server *client.ServerInfo) (string, []byte, error) {
	server.TLS = true
	return login.Auth.Start(server)
}

func TestInheritedDescriptorsThatStopTheStart(t *testing.T) {
	unixFile := func(t *testing.T) *os.File {
		file, _ := listeningFile(t, "unix", socketPath(t, "socket"))
		return file
	}
	loopbackFile := func(t *testing.T) *os.File {
		file, _ := listeningFile(t, "tcp", "127.0.0.1:0")
		return file
	}
	datagramFile := func(t *testing.T) *os.File {
		descriptor, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		file := os.NewFile(uintptr(descriptor), "datagram socket")
		t.Cleanup(func() { file.Close() })
		return file
	}
	regularFile := func(t *testing.T) *os.File {
		file, err := os.Create(filepath.Join(t.TempDir(), "file"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	everyAddress := func(network, address string) func(*testing.T) *os.File {
		return func(t *testing.T) *os.File {
			file, _ := listeningFile(t, network, address)
			return file
		}
	}
	type openFiles = []func(*testing.T) *os.File
	const proxy, notStream, namedTwice = "Unix sockets and loopback addresses alone", "must name a listening stream socket", "names a descriptor that another flag names"
	for name, refused := range map[string]struct {
		files            openFiles
		submission, imap string
		refusal          string
		more             []string
	}{
		"submission on every IPv4 address":   {openFiles{everyAddress("tcp4", "0.0.0.0:0"), unixFile}, "fd/3", "fd/4", proxy, nil},
		"IMAP on every IPv4 address":         {openFiles{unixFile, everyAddress("tcp4", "0.0.0.0:0")}, "fd/3", "fd/4", proxy, nil},
		"IMAP on every address":              {openFiles{loopbackFile, everyAddress("tcp", ":0")}, "fd/3", "fd/4", proxy, nil},
		"an address to listen on":            {openFiles{unixFile}, "fd/3", "0.0.0.0:0", proxy, nil},
		"a datagram socket":                  {openFiles{datagramFile, unixFile}, "fd/3", "fd/4", notStream, nil},
		"a file":                             {openFiles{unixFile, regularFile}, "fd/3", "fd/4", notStream, nil},
		"a descriptor left out":              {openFiles{unixFile}, "fd/3", "fd/4", notStream, nil},
		"a number that is no descriptor":     {openFiles{unixFile}, "fd/3", "fd/-1", notStream, nil},
		"one descriptor for both":            {openFiles{unixFile}, "fd/3", "fd/3", namedTwice, nil},
		"one descriptor under two spellings": {openFiles{unixFile}, "fd/3", "fd/03", namedTwice, nil},
		// The duplicate that the policy's listener holds would take the number that the first flag's file frees.
		"one descriptor for two flags around another": {openFiles{unixFile, unixFile}, "fd/3", "127.0.0.1:0", namedTwice, []string{"-listen", "fd/3", "-mta-sts-listen", "fd/4"}},
	} {
		t.Run(name, func(t *testing.T) {
			var files []*os.File
			for _, open := range refused.files {
				files = append(files, open(t))
			}
			command, _, _ := inheritingCommand(t, files, append([]string{"-tls-ended-by-proxy", "-submission-listen", refused.submission, "-imap-listen", refused.imap}, refused.more...)...)
			var logged bytes.Buffer
			command.Stderr = &logged
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			// A server that starts after all runs until the timer ends it, and then logs no refusal.
			timer := time.AfterFunc(10*time.Second, func() { command.Process.Kill() })
			defer timer.Stop()
			if err := command.Wait(); err == nil || !strings.Contains(logged.String(), refused.refusal) {
				t.Errorf("solomail ended with %v and logged %q", err, &logged)
			}
		})
	}
}
