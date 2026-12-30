// The solomail command receives one person's mail over SMTP, stores it as files, and hands that
// person's own messages to an SMTP relay. "solomail hash" prints the hash of a password that it
// reads from a terminal with the echo off, and "solomail dns" writes the server's DNS records to deSEC.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	dns01certificates "DNS-01-certificates"
	pbkdf2passwords "PBKDF2-passwords"
)

// lookupTime bounds the DNS lookups of one connection's blocklist check and of one message's
// checks, so a slow name server holds a session that long at most.
const lookupTime = 20 * time.Second

// blocklisted tells whether a DNS blocklist zone (RFC 5782) lists the peer: the zone answers the
// peer's reversed address with an address in 127.0.0.0/8. An answer in 127.255.255.0/24 reports
// the zone operator's refusal of the query, and it counts like a failed lookup as no listing.
func blocklisted(lookups context.Context, resolver resolver, blocklists []string, peer net.IP) bool {
	reversed := ""
	if ipv4 := peer.To4(); ipv4 != nil {
		reversed = fmt.Sprintf("%d.%d.%d.%d", ipv4[3], ipv4[2], ipv4[1], ipv4[0])
	} else {
		for _, octet := range peer {
			reversed = fmt.Sprintf("%x.%x.", octet&0xf, octet>>4) + reversed
		}
		reversed = strings.TrimSuffix(reversed, ".")
	}
	answers := make(chan bool, len(blocklists))
	for _, zone := range blocklists {
		go func() {
			addresses, _ := resolver.LookupIPAddr(lookups, reversed+"."+zone)
			answers <- slices.ContainsFunc(addresses, func(address net.IPAddr) bool {
				ipv4 := address.IP.To4()
				return ipv4 != nil && ipv4[0] == 127 && !(ipv4[1] == 255 && ipv4[2] == 255)
			})
		}()
	}
	listed := false
	for range blocklists {
		listed = <-answers || listed
	}
	return listed
}

// listSeparator tells whether the character parts two items of a flag's list.
func listSeparator(character rune) bool { return character == ',' || character == ' ' }

// A backend gives each connection a session that delivers to the store's mailboxes. The recipients are
// the addresses and domains that it accepts mail for, in lower case. The resolver answers the DNS
// lookups of the checks, and the blocklists are the zones that may list a peer.
type backend struct {
	hostname   string
	store      *store
	recipients map[string]bool
	resolver   resolver
	blocklists []string
	// The filter is nil for a server without a spam filter.
	filter  *spamFilter
	reports *reportServer
}

// The server asks for a session once TLS covers a connection, so the blocklists answer once for
// each connection that can send mail.
func (mailBackend *backend) newSession(connection *serverConnection) session {
	lookups, cancel := context.WithTimeout(context.Background(), lookupTime)
	defer cancel()
	return &deliverySession{backend: mailBackend, connection: connection, blocklisted: blocklisted(lookups, mailBackend.resolver, mailBackend.blocklists, connection.peer.IP)}
}

// A deliverySession's deliveredTo holds one Delivered-To header line for each recipient that it
// has accepted for the message in progress, with the address as the client wrote it. Its sender
// is that message's MAIL FROM address.
type deliverySession struct {
	*backend
	connection      *serverConnection
	sender          string
	deliveredTo     string
	blocklisted     bool
	forReportServer bool
	forMailbox      bool
}

func (receivingSession *deliverySession) mail(sender string) *reply {
	if receivingSession.blocklisted {
		return &reply{550, "5.7.1 A DNS blocklist that this server consults lists your address."}
	}
	receivingSession.sender = sender
	return nil
}

// accepted tells whether the recipients name the address as a whole or name its domain, whatever
// the letters' case. A client may write "postmaster" without a domain, which they then name only as a whole.
func accepted(recipients map[string]bool, address string) bool {
	address = strings.ToLower(address)
	return recipients[address] || recipients[address[strings.LastIndex(address, "@")+1:]]
}

func (receivingSession *deliverySession) rcpt(recipient string) *reply {
	if !accepted(receivingSession.recipients, recipient) {
		return &reply{550, "5.1.1 This server holds mail only for the addresses and domains it accepts."}
	}
	receivingSession.deliveredTo += "Delivered-To: " + recipient + "\r\n"
	if receivingSession.reports != nil && receivingSession.reports.addresses[strings.ToLower(recipient)] {
		receivingSession.forReportServer = true
	} else {
		receivingSession.forMailbox = true
	}
	return nil
}

// hostCharacters keeps the characters of a host name or an address literal and puts a question
// mark for every other one, because a client chooses each name that the stored headers quote.
func hostCharacters(name string) string {
	return strings.Map(func(character rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]", character) {
			return character
		}
		return '?'
	}, name)
}

// A headerField is one field of a message's header: its name in lower case, its value without line
// breaks, and its bytes as they arrived.
type headerField struct {
	name  string
	value string
	bytes []byte
}

// headerBytes is the length of the longest header that the server takes, and of the part of any
// header that splitHeader reads fields from, which bounds the memory that the fields take.
const headerBytes = 1 << 18

// splitHeader returns the fields of the message's header and the rest of the message from the
// header's empty line on. A field is a line with the lines after it that begin with a space or a tab.
// The fields are those that end within headerBytes, and whole is true where they are all of them.
func splitHeader(content []byte) (fields []headerField, afterHeader []byte, whole bool) {
	read := 0
	for len(content) > 0 && content[0] != '\r' && content[0] != '\n' {
		length := 0
		for length < len(content) && (length == 0 || content[length] == ' ' || content[length] == '\t') {
			lineLength := bytes.IndexByte(content[length:], '\n') + 1
			if lineLength == 0 {
				lineLength = len(content) - length
			}
			length += lineLength
		}
		if read += length; read <= headerBytes {
			name, value, _ := bytes.Cut(content[:length], []byte(":"))
			fields = append(fields, headerField{
				name:  strings.ToLower(string(bytes.TrimSpace(name))),
				value: strings.NewReplacer("\r", "", "\n", "").Replace(string(value)),
				bytes: content[:length],
			})
		}
		content = content[length:]
	}
	return fields, content, read <= headerBytes
}

// fromAddress returns the address of the From field when the fields hold exactly one From field
// and that field holds exactly one address.
func fromAddress(fields []headerField) (string, bool) {
	var addresses []*mail.Address
	froms := 0
	for _, field := range fields {
		if field.name == "from" {
			froms++
			addresses, _ = mail.ParseAddressList(field.value)
		}
	}
	if froms != 1 || len(addresses) != 1 {
		return "", false
	}
	return addresses[0].Address, true
}

var fromRefusal = &reply{550, "5.7.1 The message must carry exactly one From header that holds exactly one address."}

// data answers after a mailbox holds the message under its Return-Path, Delivered-To, Received, and
// Authentication-Results headers. The last reports the SPF, DKIM, and DMARC results, and the SPF
// check covers the MAIL FROM domain, or the HELO name under an empty MAIL FROM.
func (receivingSession *deliverySession) data(content []byte) *reply {
	lookups, cancel := context.WithTimeout(context.Background(), lookupTime)
	defer cancel()
	lookupTXT := func(name string) ([]string, error) { return receivingSession.resolver.LookupTXT(lookups, name) }
	helo := hostCharacters(receivingSession.connection.helo)
	spfDomain := receivingSession.connection.helo
	spfProperty := authenticationProperty{"smtp.helo", helo}
	atSignIndex := strings.LastIndex(receivingSession.sender, "@")
	if atSignIndex >= 0 {
		spfDomain = receivingSession.sender[atSignIndex+1:]
		spfProperty = authenticationProperty{"smtp.mailfrom", hostCharacters(spfDomain)}
	}
	spfResult := checkSPF(lookups, receivingSession.resolver, receivingSession.connection.peer.IP, receivingSession.connection.helo, receivingSession.sender[:max(atSignIndex, 0)], spfDomain)
	results := []authenticationResult{{"spf", spfResult, []authenticationProperty{spfProperty}}}
	fields, afterHeader, _ := splitHeader(content)
	// A message that ends inside its header has no body for a signature to cover.
	var verifications []dkimVerification
	if len(afterHeader) == 0 {
		results = append(results, authenticationResult{method: "dkim", result: "permerror"})
	} else if verifications = verifyDKIM(lookupTXT, fields, afterHeader, time.Now()); len(verifications) == 0 {
		results = append(results, authenticationResult{method: "dkim", result: "none"})
	}
	for _, verification := range verifications {
		results = append(results, authenticationResult{"dkim", verification.result, []authenticationProperty{{"header.d", hostCharacters(verification.domain)}}})
	}

	var keptFields bytes.Buffer
	for _, field := range fields {
		dropped := field.name == "return-path" || field.name == strings.ToLower(spamFilterField)
		if field.name == "authentication-results" {
			identifier, _, wellFormed := parseAuthenticationResults(field.value)
			dropped = !wellFormed || strings.EqualFold(identifier, receivingSession.hostname)
		}
		if !dropped {
			keptFields.Write(field.bytes)
		}
	}
	from, found := fromAddress(fields)
	if !found {
		return fromRefusal
	}
	fromDomain := from[strings.LastIndex(from, "@")+1:]

	mailboxName := "INBOX"
	dmarcResult := "none"
	lookup := dmarcLookup{lookupTXT, map[string]dmarcAnswer{}}
	lowerCaseFrom := lowerCaseDomain(fromDomain)
	record, published, verdictOpen := lookup.policyRecord(lowerCaseFrom)
	if published && record.usable {
		passes, alignedCheckFailedTemporarily := false, false
		// consider counts a check's result for the domain that the check authenticated, where the domain is aligned.
		consider := func(authenticated, result string, strict bool) {
			if result == "pass" || result == "temperror" {
				aligned, open := lookup.aligned(lowerCaseDomain(authenticated), lowerCaseFrom, strict)
				passes = passes || aligned && result == "pass"
				alignedCheckFailedTemporarily = alignedCheckFailedTemporarily || open || aligned && result == "temperror"
			}
		}
		consider(spfDomain, spfResult, record.strictSPF)
		for _, verification := range verifications {
			consider(verification.domain, verification.result, record.strictDKIM)
		}
		// A temporary failure of an aligned check leaves the verdict open only where a later pass of
		// that check would change what happens to the message.
		switch {
		case passes:
			dmarcResult = "pass"
		case alignedCheckFailedTemporarily && record.policy == "none":
			dmarcResult = "temperror"
		case alignedCheckFailedTemporarily:
			verdictOpen = true
		case record.policy == "quarantine":
			mailboxName = "Junk"
			dmarcResult = "fail"
		case record.policy == "reject":
			return &reply{550, "5.7.1 The message fails DMARC, and the policy of its From domain asks to reject it."}
		default:
			dmarcResult = "fail"
		}
	} else if published {
		dmarcResult = "permerror"
	}
	if verdictOpen {
		return &reply{451, "4.7.1 A DNS lookup failed temporarily, so the DMARC verdict for the message is still open."}
	}
	results = append(results, authenticationResult{"dmarc", dmarcResult, []authenticationProperty{{"header.from", hostCharacters(fromDomain)}}})

	if receivingSession.forReportServer {
		var signed []string
		for _, verification := range verifications {
			if verification.result == "pass" {
				signed = append(signed, hostCharacters(verification.domain))
			}
		}
		switch err := receivingSession.reports.deliver(content, signed); {
		case errors.Is(err, errNotReport):
			if !receivingSession.forMailbox {
				return &reply{550, "5.6.0 This address takes DMARC and TLS reports alone."}
			}
		case err != nil:
			log.Print(err)
			return &reply{451, "4.3.0 The server failed to store the report."}
		}
		if !receivingSession.forMailbox {
			return nil
		}
	}

	state := receivingSession.connection.tlsState
	added := "Return-Path: <" + receivingSession.sender + ">\r\n" + receivingSession.deliveredTo + fmt.Sprintf("Received: from %s (%s) by %s with ESMTPS (%s %s); %s\r\nAuthentication-Results: %s\r\n",
		helo, receivingSession.connection.peer, receivingSession.hostname, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z),
		formatAuthenticationResults(receivingSession.hostname, results))
	if receivingSession.filter != nil {
		// The filter reads the message with the server's own Authentication-Results field, as a later training reads the stored file.
		verdict := "untrained"
		if score, trained := receivingSession.filter.score(tokenize(slices.Concat([]byte(added), keptFields.Bytes(), afterHeader[:min(len(afterHeader), tokenizedBytes)]), receivingSession.hostname)); trained {
			switch {
			case score >= spamCutoff:
				mailboxName = "Junk"
				verdict = "spam"
			case score <= hamCutoff:
				verdict = "ham"
			default:
				verdict = "unsure"
			}
			verdict += fmt.Sprintf(" score=%.4f", score)
		}
		added += spamFilterField + ": " + verdict + "\r\n"
	}
	target, err := receivingSession.store.mailbox(mailboxName)
	if err == nil {
		_, err = target.deliver(io.MultiReader(strings.NewReader(added), &keptFields, bytes.NewReader(afterHeader)), nil, time.Now())
	}
	if err != nil {
		log.Print(err)
		return storeFailure
	}
	return nil
}

var storeFailure = &reply{451, "4.3.0 The server failed to store the message."}

func (receivingSession *deliverySession) reset() {
	receivingSession.sender = ""
	receivingSession.deliveredTo = ""
	receivingSession.forReportServer, receivingSession.forMailbox = false, false
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "hash" {
		// A signal ends the read, which turns the terminal's echo on again.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		password, err := readSecret(ctx, os.Stdin, "Password: ")
		stop()
		if err != nil {
			log.Fatal(err)
		}
		hash, err := pbkdf2passwords.DollarFirst.Hash(password, pbkdf2passwords.Iterations, nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(hash)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "dns" {
		// A signal ends the command's requests, and the command then deletes the token of its run.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		err := dnsCommand(ctx, os.Args[2:], os.Stdin, os.Stdout, nil)
		stop()
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	listen := flag.String("listen", "127.0.0.1:2525", "address to serve SMTP on, or fd/N for a listening stream socket inherited as descriptor N")
	submissionListen := flag.String("submission-listen", "127.0.0.1:4650", "address to serve submission on, or fd/N for a listening stream socket inherited as descriptor N")
	imapListen := flag.String("imap-listen", "127.0.0.1:9930", "address to serve IMAP on, or fd/N for a listening stream socket inherited as descriptor N")
	tlsEndedByProxy := flag.Bool("tls-ended-by-proxy", false, "serve submission and IMAP without TLS, for a proxy on this machine that ends TLS, on Unix sockets and loopback addresses alone")
	smtpConnections := flag.Int("smtp-connections", 50, "number of SMTP clients to speak with at a time, at least 1")
	dataDirectory := flag.String("data-directory", "", "directory that holds the mailboxes and the queue")
	hostname := flag.String("hostname", "", "name that the server gives for itself")
	recipients := flag.String("recipients", "", "addresses and domains to accept mail for, separated by commas")
	user := flag.String("user", "", "name of the one user")
	passwordHashFile := flag.String("password-hash", "", "file that holds the hash of the user's password, as \"solomail hash\" prints it")
	relayAddress := flag.String("relay", "", "host name and port of the SMTP relay that takes every submitted message over TLS")
	relayUser := flag.String("relay-user", "", "name that logs in to the relay")
	relayPasswordFile := flag.String("relay-password", "", "file that holds the password of the relay's login")
	dkimDomain := flag.String("dkim-domain", "", "domain that signs each submitted message with DKIM")
	dkimSelector := flag.String("dkim-selector", "", "selector under which the domain publishes the DKIM key")
	dkimKeyFile := flag.String("dkim-key", "", "file that holds the DKIM private key, RSA or Ed25519, as PKCS #8 in PEM")
	certificateFile := flag.String("certificate", "", "file that holds the TLS certificate chain in PEM, for a server without -desec-token")
	certificateKeyFile := flag.String("certificate-key", "", "file that holds the certificate's private key in PEM")
	desecTokenFile := flag.String("desec-token", "", "file that holds the secret of the server's deSEC token, with which the server obtains its certificate through ACME")
	desecAPI := flag.String("desec-api", "https://desec.io/api/v1", "URL of deSEC's API")
	acmeDirectory := flag.String("acme-directory", "https://acme-v02.api.letsencrypt.org/directory", "URL of the ACME server's directory")
	messageBytes := flag.Int64("message-bytes", 50_000_000, "number of bytes of the largest message to accept")
	largeMessageCount := flag.Int("large-message-count", 2, "number of messages of more than 1 MiB to hold at a time, at least 1")
	recipientLimit := flag.Int("recipient-limit", 100, "number of recipients to accept for one message")
	timeout := flag.Duration("timeout", 5*time.Minute, "time to wait for a client to send a command or take a reply, and for the relay to answer")
	messageTimeout := flag.Duration("message-timeout", 30*time.Minute, "time to wait for a client to send a whole message after DATA")
	blocklists := flag.String("blocklists", "", "DNS blocklist zones that refuse a listed peer, separated by commas")
	filtering := flag.Bool("spam-filter", true, "file each delivery in INBOX or Junk by a statistical spam filter")
	mtaSTSListen := flag.String("mta-sts-listen", "", "address to serve the MTA-STS policy over HTTP on, for a web server to proxy, or fd/N for a listening stream socket inherited as descriptor N")
	mtaSTSTLSListen := flag.String("mta-sts-tls-listen", "", "address to serve the MTA-STS policy over HTTPS on, for a server with -desec-token")
	mtaSTSDomains := flag.String("mta-sts-domains", "", "domains whose \"mta-sts\" names the certificate of -mta-sts-tls-listen holds, separated by commas")
	mtaSTSPolicy := mtaSTSFlags(flag.CommandLine)
	publicKeyFile := flag.String("pgp-public-key", "", "OpenPGP public key in binary form, which the listener of -mta-sts-listen serves through Web Key Directory")
	deliverySocket := flag.String("delivery-socket", "", "path of the Unix socket on which report-server takes the messages of -report-addresses")
	reportAddresses := flag.String("report-addresses", "", "addresses whose mail goes to the report server, separated by commas")
	flag.Parse()
	if *dataDirectory == "" || *hostname == "" || *recipients == "" || *user == "" || *passwordHashFile == "" || *relayAddress == "" || *relayUser == "" || *relayPasswordFile == "" || *dkimDomain == "" || *dkimSelector == "" || *dkimKeyFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *largeMessageCount < 1 {
		log.Fatal("solomail takes a -large-message-count of at least 1.")
	}
	if *smtpConnections < 1 {
		log.Fatal("solomail takes an -smtp-connections of at least 1.")
	}
	if (*certificateFile == "") != (*certificateKeyFile == "") || (*desecTokenFile == "") == (*certificateFile == "") {
		log.Fatal("solomail takes either -desec-token or both -certificate and -certificate-key.")
	}
	if (*mtaSTSTLSListen == "") != (*mtaSTSDomains == "") || *mtaSTSTLSListen != "" && *desecTokenFile == "" {
		log.Fatal("solomail takes -mta-sts-tls-listen and -mta-sts-domains together, and only with -desec-token.")
	}
	if (*deliverySocket == "") != (*reportAddresses == "") {
		log.Fatal("solomail takes -delivery-socket and -report-addresses together.")
	}
	var publicKey []byte
	if *publicKeyFile != "" {
		if *mtaSTSListen == "" {
			log.Fatal("solomail takes -pgp-public-key only with -mta-sts-listen.")
		}
		content, err := os.ReadFile(*publicKeyFile)
		if err == nil {
			publicKey, err = openPGPPublicKey(content)
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	// solomail takes each inherited socket before it opens a file of its own, which could take the number
	// of a descriptor that the parent left out. It checks every number before it makes a listener,
	// because a listener's own descriptor takes the lowest free number.
	const proxyRefusal = "With -tls-ended-by-proxy, solomail serves submission and IMAP on Unix sockets and loopback addresses alone, unlike %s."
	var sockets []*os.File
	named := map[uint64]bool{}
	for index, address := range []string{*listen, *mtaSTSListen, *submissionListen, *imapListen} {
		number, inherits := strings.CutPrefix(address, "fd/")
		if !inherits {
			host, _, err := net.SplitHostPort(address)
			// SMTP keeps STARTTLS behind a proxy and the policy's listener serves public files, so the first two take any address.
			if ip := net.ParseIP(host); index > 1 && *tlsEndedByProxy && (err != nil || ip == nil || !ip.IsLoopback()) {
				log.Fatalf(proxyRefusal, address)
			}
			continue
		}
		descriptor, err := strconv.ParseUint(number, 10, 31)
		socketType := 0
		if err == nil {
			socketType, err = syscall.GetsockoptInt(int(descriptor), syscall.SOL_SOCKET, syscall.SO_TYPE)
		}
		if err != nil || socketType != syscall.SOCK_STREAM {
			log.Fatalf("%s must name a listening stream socket that solomail inherits.", address)
		}
		// A second file of one number would close whichever listener's duplicate took the number after the first file freed it.
		if named[descriptor] {
			log.Fatalf("%s names a descriptor that another flag names.", address)
		}
		named[descriptor] = true
		sockets = append(sockets, os.NewFile(uintptr(descriptor), address))
	}
	inherited := map[string]net.Listener{}
	for _, socket := range sockets {
		listener, err := net.FileListener(socket)
		if err != nil {
			log.Fatal(err)
		}
		// The listener holds a duplicate of the socket.
		socket.Close()
		if address, overTCP := listener.Addr().(*net.TCPAddr); *tlsEndedByProxy && overTCP && !address.IP.IsLoopback() && socket.Name() != *listen && socket.Name() != *mtaSTSListen {
			log.Fatalf(proxyRefusal, socket.Name()+" on "+address.String())
		}
		inherited[socket.Name()] = listener
	}
	opened, err := openStore(*dataDirectory)
	if err != nil {
		log.Fatal(err)
	}
	receiving := &backend{hostname: *hostname, store: opened, recipients: map[string]bool{}, resolver: net.DefaultResolver,
		blocklists: strings.FieldsFunc(*blocklists, listSeparator)}
	if *filtering {
		receiving.filter = openSpamFilter(filepath.Join(*dataDirectory, spamFilterName), *hostname)
	}
	if *deliverySocket != "" {
		receiving.reports = newReportServer(*deliverySocket, *reportAddresses)
	}
	encryption := &tls.Config{}
	if *desecTokenFile == "" {
		certificate, err := tls.LoadX509KeyPair(*certificateFile, *certificateKeyFile)
		if err != nil {
			log.Fatal(err)
		}
		encryption.Certificates = []tls.Certificate{certificate}
	} else {
		desecToken, err := os.ReadFile(*desecTokenFile)
		if err != nil {
			log.Fatal(err)
		}
		var mtaSTSNames []string
		for _, domain := range strings.FieldsFunc(*mtaSTSDomains, listSeparator) {
			mtaSTSNames = append(mtaSTSNames, "mta-sts."+strings.ToLower(domain))
		}
		obtained, err := openCertificates(*dataDirectory, *hostname, mtaSTSNames, dns01certificates.DeSEC{APIURL: *desecAPI, Secret: strings.TrimSpace(string(desecToken)), Client: dns01certificates.HTTPSClient(nil)}, *acmeDirectory)
		if err != nil {
			log.Fatal(err)
		}
		encryption.GetCertificate = obtained.certificate
		if *mtaSTSTLSListen != "" {
			policy, err := mtaSTSPolicy(*hostname)
			if err != nil {
				log.Fatal(err)
			}
			// The ACME server validates each name of the policy on this listener, and a connection of
			// its protocol ends with the handshake (RFC 8737 section 3).
			policyServer := &http.Server{Addr: *mtaSTSTLSListen, Handler: mtaSTSHandler(policy), ReadTimeout: *timeout, WriteTimeout: *timeout,
				TLSConfig:    &tls.Config{GetCertificate: obtained.certificate, NextProtos: []string{"http/1.1", tlsAlpnProtocol}},
				TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){tlsAlpnProtocol: func(*http.Server, *tls.Conn, http.Handler) {}}}
			go func() { log.Fatal(policyServer.ListenAndServeTLS("", "")) }()
		}
		go func() {
			for {
				time.Sleep(obtained.renewDue())
			}
		}()
	}
	for _, recipient := range strings.Split(*recipients, ",") {
		receiving.recipients[strings.ToLower(strings.TrimSpace(recipient))] = true
	}
	if receiving.reports != nil {
		for address := range receiving.reports.addresses {
			if !accepted(receiving.recipients, address) {
				log.Fatalf("-report-addresses names %s, which -recipients leaves out.", address)
			}
		}
	}
	passwordHash, err := os.ReadFile(*passwordHashFile)
	if err != nil {
		log.Fatal(err)
	}
	dkimKeyPEM, err := os.ReadFile(*dkimKeyFile)
	if err != nil {
		log.Fatal(err)
	}
	dkimKeyBlock, _ := pem.Decode(dkimKeyPEM)
	if dkimKeyBlock == nil {
		log.Fatal("The file of -dkim-key must hold a private key in PEM.")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(dkimKeyBlock.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	dkimKey, signs := parsedKey.(crypto.Signer)
	if !signs {
		log.Fatal("The file of -dkim-key must hold a key that signs.")
	}
	relayPassword, err := os.ReadFile(*relayPasswordFile)
	if err != nil {
		log.Fatal(err)
	}
	queue, err := openQueue(filepath.Join(*dataDirectory, queueName), relay{address: *relayAddress, user: *relayUser, password: strings.TrimRight(string(relayPassword), "\r\n"), timeout: *timeout}, *hostname, receiving.store)
	if err != nil {
		log.Fatal(err)
	}
	account, err := accountOf(*user, strings.TrimSpace(string(passwordHash)))
	if err != nil {
		log.Fatal(err)
	}
	submitting := &submission{recipients: receiving.recipients,
		signer: dkimSigner{*dkimDomain, *dkimSelector, dkimKey}, queue: queue}
	// A signature of an empty message shows at the start whether the key is of a type that signs DKIM.
	if _, err := submitting.signer.signatureField(nil, nil, time.Now()); err != nil {
		log.Fatal(err)
	}
	listenOn := func(address string) (net.Listener, error) {
		if listener, found := inherited[address]; found {
			return listener, nil
		}
		return net.Listen("tcp", address)
	}
	listener, err := listenOn(*listen)
	if err != nil {
		log.Fatal(err)
	}
	// Submission and IMAP speak TLS from the first byte, unless a proxy ends it.
	listenForUser := func(address string) (net.Listener, error) {
		listener, err := listenOn(address)
		if err != nil || *tlsEndedByProxy {
			return listener, err
		}
		return tls.NewListener(listener, encryption), nil
	}
	submissionListener, err := listenForUser(*submissionListen)
	if err != nil {
		log.Fatal(err)
	}
	large := newLargeMessages(*largeMessageCount)
	serving := server{largeMessages: large, hostname: *hostname, messageBytes: *messageBytes, recipientLimit: *recipientLimit, timeout: *timeout, messageTimeout: *messageTimeout, encryption: encryption, newSession: receiving.newSession}
	submissionServing := serving
	submissionServing.account, submissionServing.tlsEndedByProxy, submissionServing.newSession = &account, *tlsEndedByProxy, submitting.newSession
	// Only the SMTP listener takes the bound, so its clients leave the submission listener open to the user.
	serving.connections = make(chan struct{}, *smtpConnections)
	go func() { log.Fatal(submissionServing.serve(submissionListener)) }()
	imapListener, err := listenForUser(*imapListen)
	if err != nil {
		log.Fatal(err)
	}
	// RFC 3501 section 5.4 asks for 30 minutes before a logged-in client's connection times out.
	go func() {
		log.Fatal((&imapServer{largeMessages: large, account: &account, store: opened, filter: receiving.filter, messageBytes: *messageBytes, timeout: *timeout, idleTimeout: max(*timeout, 30*time.Minute),
			messageTimeout: *messageTimeout, loginPause: 2 * time.Second}).serve(imapListener))
	}()
	if *mtaSTSListen != "" {
		policy, err := mtaSTSPolicy(*hostname)
		if err != nil {
			log.Fatal(err)
		}
		router := mtaSTSHandler(policy)
		if publicKey != nil {
			addWKDHandlers(router, publicKey)
		}
		policyListener, err := listenOn(*mtaSTSListen)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			log.Fatal((&http.Server{Handler: router, ReadTimeout: *timeout, WriteTimeout: *timeout}).Serve(policyListener))
		}()
	}
	go func() {
		for {
			var timer <-chan time.Time
			if wait, waits := queue.sendDue(); waits {
				timer = time.After(wait)
			}
			select {
			case <-queue.added:
			case <-timer:
			}
		}
	}()
	log.Fatal(serving.serve(listener))
}
