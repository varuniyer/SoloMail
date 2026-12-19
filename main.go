// The imaild command receives one person's mail over SMTP with STARTTLS and stores each message as
// a file in a mailbox directory under a data directory. It hands that person's own messages from a
// submission listener to an SMTP relay. "imaild hash" prints the hash of a password on standard input.
package main

import (
	"bufio"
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
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/emersion/go-smtp"
	"golang.org/x/net/publicsuffix"
)

// lookupTime bounds the DNS lookups of one connection's blocklist check and of one message's
// checks, so a slow name server holds a session that long at most.
const lookupTime = 20 * time.Second

// blocklisted tells whether a DNS blocklist zone (RFC 5782) lists the peer: the zone answers the
// peer's reversed address with an address in 127.0.0.0/8. An answer in 127.255.255.0/24 reports
// the zone operator's refusal of the query, and it counts like a failed lookup as no listing.
func blocklisted(lookups context.Context, resolver spf.DNSResolver, blocklists []string, peer net.IP) bool {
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

// A backend gives each connection a session that delivers to the store's mailboxes. The recipients are
// the addresses and domains that it accepts mail for, in lower case. The resolver answers the DNS
// lookups of the checks, and the blocklists are the zones that may list a peer.
type backend struct {
	store      *store
	recipients map[string]bool
	resolver   spf.DNSResolver
	blocklists []string
}

// go-smtp asks for a new session at the first EHLO after STARTTLS, so the blocklists answer once
// for each connection that can send mail.
func (b *backend) NewSession(connection *smtp.Conn) (smtp.Session, error) {
	opened := &deliverySession{backend: b, connection: connection}
	if _, encrypted := connection.TLSConnectionState(); encrypted {
		lookups, cancel := context.WithTimeout(context.Background(), lookupTime)
		defer cancel()
		opened.blocklisted = blocklisted(lookups, b.resolver, b.blocklists, connection.Conn().RemoteAddr().(*net.TCPAddr).IP)
	}
	return opened, nil
}

// A deliverySession's deliveredTo holds one Delivered-To header line for each recipient that it has
// accepted for the message in progress, with the address as the client wrote it. Its sender is
// that message's MAIL FROM address.
type deliverySession struct {
	*backend
	connection  *smtp.Conn
	sender      string
	deliveredTo string
	blocklisted bool
}

// Mail admits a message only on a connection that STARTTLS has encrypted, with RFC 3207's reply.
func (s *deliverySession) Mail(sender string, _ *smtp.MailOptions) error {
	if _, encrypted := s.connection.TLSConnectionState(); !encrypted {
		return &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Must issue a STARTTLS command first"}
	}
	if s.blocklisted {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "A DNS blocklist that this server consults lists your address."}
	}
	s.sender = sender
	return nil
}

// accepted tells whether the recipients name the address as a whole or name its domain, whatever
// the letters' case. go-smtp passes "postmaster" without a domain, which they then name only as a whole.
func accepted(recipients map[string]bool, address string) bool {
	address = strings.ToLower(address)
	return recipients[address] || recipients[address[strings.LastIndex(address, "@")+1:]]
}

func (s *deliverySession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if !accepted(s.recipients, to) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "This server holds mail only for the addresses and domains it accepts."}
	}
	s.deliveredTo += "Delivered-To: " + to + "\r\n"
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

// organizationalDomain returns the domain one label below the domain's public suffix, in lower
// case, or the whole domain when it is a public suffix itself.
func organizationalDomain(domain string) string {
	organizational, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domain))
	if err != nil {
		return strings.ToLower(domain)
	}
	return organizational
}

// aligned tells whether DMARC counts a check of the authenticated domain for the From domain: the
// two are equal under strict alignment and share an organizational domain under relaxed alignment.
func aligned(authenticated, from string, mode dmarc.AlignmentMode) bool {
	if mode == dmarc.AlignmentStrict {
		return strings.EqualFold(authenticated, from)
	}
	return organizationalDomain(authenticated) == organizationalDomain(from)
}

// A headerField is one field of a message's header: its name in lower case, its value without line
// breaks, and its bytes as they arrived.
type headerField struct {
	name  string
	value string
	bytes []byte
}

// splitHeader returns the fields of the message's header and the rest of the message from the
// header's empty line on. A field is a line with the lines after it that begin with a space or a tab.
func splitHeader(content []byte) ([]headerField, []byte) {
	var fields []headerField
	for len(content) > 0 && content[0] != '\r' && content[0] != '\n' {
		length := 0
		for length < len(content) && (length == 0 || content[length] == ' ' || content[length] == '\t') {
			lineLength := bytes.IndexByte(content[length:], '\n') + 1
			if lineLength == 0 {
				lineLength = len(content) - length
			}
			length += lineLength
		}
		name, value, _ := bytes.Cut(content[:length], []byte(":"))
		fields = append(fields, headerField{
			name:  strings.ToLower(string(bytes.TrimSpace(name))),
			value: strings.NewReplacer("\r", "", "\n", "").Replace(string(value)),
			bytes: content[:length],
		})
		content = content[length:]
	}
	return fields, content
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

var fromRefusal = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "The message must carry exactly one From header that holds exactly one address."}

// Data answers after a mailbox holds the message under its Return-Path, Delivered-To, Received, and
// Authentication-Results headers. The last reports the SPF, DKIM, and DMARC results, and the SPF
// check covers the MAIL FROM domain, or the HELO name under an empty MAIL FROM.
func (s *deliverySession) Data(message io.Reader) error {
	content, err := io.ReadAll(message)
	if err != nil {
		return err
	}
	lookups, cancel := context.WithTimeout(context.Background(), lookupTime)
	defer cancel()
	lookupTXT := func(name string) ([]string, error) { return s.resolver.LookupTXT(lookups, name) }
	helo := hostCharacters(s.connection.Hostname())
	spfDomain := s.connection.Hostname()
	spfResult, _ := spf.CheckHostWithSender(s.connection.Conn().RemoteAddr().(*net.TCPAddr).IP, s.connection.Hostname(), s.sender, spf.WithResolver(s.resolver), spf.WithContext(lookups))
	spfReport := &authres.SPFResult{Value: authres.ResultValue(spfResult)}
	if at := strings.LastIndex(s.sender, "@"); at >= 0 {
		spfDomain = s.sender[at+1:]
		spfReport.From = hostCharacters(spfDomain)
	} else {
		spfReport.Helo = helo
	}
	results := []authres.Result{spfReport}
	// go-msgauth verifies the first ten signatures, which bounds the work that one message asks for.
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(content), &dkim.VerifyOptions{
		LookupTXT:        lookupTXT,
		MaxVerifications: 10,
	})
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		results = append(results, &authres.DKIMResult{Value: authres.ResultPermError})
	} else if len(verifications) == 0 {
		results = append(results, &authres.DKIMResult{Value: authres.ResultNone})
	}
	for _, verification := range verifications {
		report := &authres.DKIMResult{Value: authres.ResultFail, Domain: hostCharacters(verification.Domain)}
		switch {
		case verification.Err == nil:
			report.Value = authres.ResultPass
		case dkim.IsTempFail(verification.Err):
			report.Value = authres.ResultTempError
		case dkim.IsPermFail(verification.Err):
			report.Value = authres.ResultPermError
		}
		results = append(results, report)
	}

	fields, afterHeader := splitHeader(content)
	var keptFields bytes.Buffer
	for _, field := range fields {
		dropped := field.name == "return-path"
		if field.name == "authentication-results" {
			identifier, _, err := authres.Parse(field.value)
			dropped = err != nil || strings.EqualFold(identifier, s.connection.Server().Domain)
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
	dmarcReport := &authres.DMARCResult{Value: authres.ResultNone, From: hostCharacters(fromDomain)}
	record, err := dmarc.LookupWithOptions(fromDomain, &dmarc.LookupOptions{LookupTXT: lookupTXT})
	inherited := err == dmarc.ErrNoPolicy && organizationalDomain(fromDomain) != strings.ToLower(fromDomain)
	if inherited {
		record, err = dmarc.LookupWithOptions(organizationalDomain(fromDomain), &dmarc.LookupOptions{LookupTXT: lookupTXT})
	}
	verdictOpen := dmarc.IsTempFail(err)
	if err == nil {
		policy := record.Policy
		if inherited && record.SubdomainPolicy != "" {
			policy = record.SubdomainPolicy
		}
		spfAligned := aligned(spfDomain, fromDomain, record.SPFAlignment)
		passes := spfAligned && spfResult == spf.Pass
		alignedCheckFailedTemporarily := spfAligned && spfResult == spf.TempError
		for _, verification := range verifications {
			if aligned(verification.Domain, fromDomain, record.DKIMAlignment) {
				passes = passes || verification.Err == nil
				alignedCheckFailedTemporarily = alignedCheckFailedTemporarily || dkim.IsTempFail(verification.Err)
			}
		}
		// A temporary failure of an aligned check leaves the verdict open only where a later pass of
		// that check would change what happens to the message.
		switch {
		case passes:
			dmarcReport.Value = authres.ResultPass
		case alignedCheckFailedTemporarily && policy == dmarc.PolicyNone:
			dmarcReport.Value = authres.ResultTempError
		case alignedCheckFailedTemporarily:
			verdictOpen = true
		case policy == dmarc.PolicyQuarantine:
			mailboxName = "Junk"
			dmarcReport.Value = authres.ResultFail
		case policy == dmarc.PolicyReject:
			return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "The message fails DMARC, and the policy of its From domain asks to reject it."}
		default:
			dmarcReport.Value = authres.ResultFail
		}
	} else if err != dmarc.ErrNoPolicy {
		dmarcReport.Value = authres.ResultPermError
	}
	if verdictOpen {
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 1}, Message: "A DNS lookup failed temporarily, so the DMARC verdict for the message is still open."}
	}
	results = append(results, dmarcReport)

	state, _ := s.connection.TLSConnectionState()
	target, err := s.store.mailbox(mailboxName)
	if err == nil {
		_, err = target.deliver(io.MultiReader(strings.NewReader("Return-Path: <"+s.sender+">\r\n"+s.deliveredTo+fmt.Sprintf("Received: from %s (%s) by %s with ESMTPS (%s %s); %s\r\nAuthentication-Results: %s\r\n",
			helo, s.connection.Conn().RemoteAddr(), s.connection.Server().Domain, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), time.Now().Format(time.RFC1123Z),
			authres.Format(s.connection.Server().Domain, results))), &keptFields, bytes.NewReader(afterHeader)))
	}
	if err != nil {
		log.Print(err)
		return storeFailure
	}
	return nil
}

var storeFailure = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "The server failed to store the message."}

func (s *deliverySession) Reset() {
	s.sender = ""
	s.deliveredTo = ""
}

func (s *deliverySession) Logout() error {
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "hash" {
		password, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		// The count is the one that OWASP's Password Storage Cheat Sheet gives for PBKDF2-HMAC-SHA-256.
		hash, err := hashPassword(strings.TrimRight(password, "\r\n"), 600_000)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(hash)
		return
	}
	listen := flag.String("listen", "127.0.0.1:2525", "address to serve SMTP on")
	submissionListen := flag.String("submission-listen", "127.0.0.1:4650", "address to serve submission over TLS on")
	data := flag.String("data", "", "directory that holds the mailboxes and the queue")
	hostname := flag.String("hostname", "", "name that the server gives for itself")
	recipients := flag.String("recipients", "", "addresses and domains to accept mail for, separated by commas")
	user := flag.String("user", "", "name of the one user")
	passwordHashFile := flag.String("password-hash", "", "file that holds the hash of the user's password, as \"imaild hash\" prints it")
	relayAddress := flag.String("relay", "", "host name and port of the SMTP relay that takes every submitted message over TLS")
	relayUser := flag.String("relay-user", "", "name that logs in to the relay")
	relayPasswordFile := flag.String("relay-password", "", "file that holds the password of the relay's login")
	dkimDomain := flag.String("dkim-domain", "", "domain that signs each submitted message with DKIM")
	dkimSelector := flag.String("dkim-selector", "", "selector under which the domain publishes the DKIM key")
	dkimKeyFile := flag.String("dkim-key", "", "file that holds the DKIM private key, RSA or Ed25519, as PKCS #8 in PEM")
	certificateFile := flag.String("certificate", "", "file that holds the TLS certificate chain in PEM")
	keyFile := flag.String("key", "", "file that holds the certificate's private key in PEM")
	messageBytes := flag.Int64("message-bytes", 50_000_000, "number of bytes that a message must stay below")
	recipientLimit := flag.Int("recipient-limit", 100, "number of recipients to accept for one message")
	timeout := flag.Duration("timeout", 5*time.Minute, "time to wait for a client to send a command or take a reply, and for the relay to answer")
	blocklists := flag.String("blocklists", "", "DNS blocklist zones that refuse a listed peer, separated by commas")
	flag.Parse()
	if *data == "" || *hostname == "" || *recipients == "" || *user == "" || *passwordHashFile == "" || *relayAddress == "" || *relayUser == "" || *relayPasswordFile == "" || *dkimDomain == "" || *dkimSelector == "" || *dkimKeyFile == "" || *certificateFile == "" || *keyFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	receiving := &backend{store: &store{directory: *data, mailboxes: map[string]*mailbox{}}, recipients: map[string]bool{}, resolver: net.DefaultResolver,
		blocklists: strings.FieldsFunc(*blocklists, func(character rune) bool { return character == ',' || character == ' ' })}
	if _, err := receiving.store.mailbox("INBOX"); err != nil {
		log.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(*certificateFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	for _, recipient := range strings.Split(*recipients, ",") {
		receiving.recipients[strings.ToLower(strings.TrimSpace(recipient))] = true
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
	queue, err := openQueue(filepath.Join(*data, "queue"), relay{address: *relayAddress, user: *relayUser, password: strings.TrimRight(string(relayPassword), "\r\n"), timeout: *timeout}, *hostname, receiving.store)
	if err != nil {
		log.Fatal(err)
	}
	account, err := accountOf(*user, strings.TrimSpace(string(passwordHash)))
	if err != nil {
		log.Fatal(err)
	}
	submitting := &submission{account: account, recipients: receiving.recipients,
		signing: signing(*dkimDomain, *dkimSelector, dkimKey), queue: queue}
	// go-msgauth signs with an RSA or Ed25519 key and returns an error for a key of another type.
	trial, err := dkim.NewSigner(submitting.signing)
	if err != nil {
		log.Fatal(err)
	}
	trial.Close()
	server := smtp.NewServer(receiving)
	server.Addr = *listen
	submissionServer := smtp.NewServer(submitting)
	submissionServer.Addr = *submissionListen
	for _, configured := range []*smtp.Server{server, submissionServer} {
		configured.Domain = *hostname
		configured.MaxMessageBytes = *messageBytes
		configured.MaxRecipients = *recipientLimit
		configured.ReadTimeout = *timeout
		configured.WriteTimeout = *timeout
		configured.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	}
	go func() { log.Fatal(submissionServer.ListenAndServeTLS()) }()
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
	log.Fatal(server.ListenAndServe())
}
