package main

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// requireTokens fails the test unless the message's tokens hold each token of present and none of absent.
func requireTokens(t *testing.T, message string, present, absent []string) []string {
	t.Helper()
	tokens := tokenize([]byte(strings.ReplaceAll(message, "\n", "\r\n")), serverName)
	for _, token := range present {
		if !slices.Contains(tokens, token) {
			t.Errorf("the tokens lack %q: %q", token, tokens)
		}
	}
	for _, token := range absent {
		if slices.Contains(tokens, token) {
			t.Errorf("the tokens hold %q: %q", token, tokens)
		}
	}
	return tokens
}

func TestTokenizeTagsTheHeaderFields(t *testing.T) {
	tokens := requireTokens(t, `Subject: Folded WORDS of
	a =?utf-8?B?Z3LDvMOfZQ==?= and =?iso-8859-1?Q?caf=E9?= and =?koi8-r?B?8NLJ18XU?= extraordinarily
From: =?utf-8?Q?J=C3=BCrgen?= Example <Sender@Mail.Example.ORG>
To: First Person <first@example.net>, second@example.com
Cc: third@example.net
Reply-To: reply@other.example
X-Other: unread

body
`, []string{"subject:folded", "subject:words", "subject:grüße", "subject:café", "subject:ðòé×åô", "subject-long:e10", "from-name:jürgen", "from-name:example",
		"from-address:sender@mail.example.org", "from-domain:mail.example.org", "to-name:first", "to-address:first@example.net", "to-address:second@example.com",
		"to-domain:example.com", "cc-address:third@example.net", "body:body"},
		[]string{"subject:of", "subject:a", "body:unread", "body:reply@other.example"})
	if len(tokens) != 20 {
		t.Errorf("the message has %d tokens: %q", len(tokens), tokens)
	}
}

func TestTokenizeTakesTheAuthenticationResultsOfTheServerAlone(t *testing.T) {
	const message = `Authentication-Results: %s; spf=pass smtp.mailfrom=example.org; dkim=fail header.d=example.org; dkim=pass header.d=other.example; dmarc=fail header.from=example.org
From: sender@Example.org

text
`
	authenticationTokens := []string{"authentication:spf=pass", "authentication:example.org spf=pass", "authentication:dkim=fail", "authentication:example.org dkim=fail",
		"authentication:dkim=pass", "authentication:example.org dkim=pass", "authentication:dmarc=fail", "authentication:example.org dmarc=fail"}
	requireTokens(t, fmt.Sprintf(message, "MAIL.example.org"), authenticationTokens, nil)
	requireTokens(t, fmt.Sprintf(message, "other.example.org"), nil, authenticationTokens)
	// A field that the grammar refuses and a field below the header's end count as little as another server's.
	requireTokens(t, fmt.Sprintf(message, "mail.example.org; spf=pass (unclosed"), nil, authenticationTokens)
	requireTokens(t, "From: sender@example.org\n\n"+fmt.Sprintf(message, serverName), nil, authenticationTokens)
}

func TestTokenizeReadsEachPartOfNestedMultiparts(t *testing.T) {
	requireTokens(t, `Content-Type: multipart/mixed; boundary=outer

--outer
Content-Type: multipart/alternative; boundary="inner"

--inner
Content-Type: text/plain; charset=us-ascii

plain words
--inner
Content-Type: text/html
Content-Transfer-Encoding: quoted-printable

<p>marked=20up w=
ords</p>
--inner--
--outer
Content-Type: message/rfc822

Subject: carried subject
Content-Type: text/plain

carried text
--outer
Content-Type: application/pdf; name="Invoice-2026.final.PDF"
Content-Transfer-Encoding: base64

dW5yZWFkIGF0dGFjaG1lbnQ=
--outer
Content-Type: text/plain
Content-Disposition: attachment; filename*=utf-8''notes%20%C3%BCber.txt

attached text
--outer--
`, []string{"body:plain", "body:words", "charset:us-ascii", "body:marked", "body:carried", "body:text", "attachment-type:application/pdf", "attachment-name:invoice",
		"attachment-name:2026", "attachment-name:final", "attachment-name:pdf", "attachment-name:notes", "attachment-name:über", "attachment-name:txt", "body:attached"},
		[]string{"subject:carried", "body:unread", "body:attachment", "attachment-type:text/plain", "body:w="})

	// Parts inside one another are read down to the depth of parseEntity, and the tokenizer takes the rest as text.
	deep := ""
	for level := range 2 * entityDepth {
		deep += fmt.Sprintf("Content-Type: multipart/mixed; boundary=b%d\n\n--b%d\n", level, level)
	}
	requireTokens(t, deep+"Content-Type: text/plain\n\ninnermost\n", []string{"body:innermost"}, nil)
	// A multipart entity whose boundary never appears is text to a client that shows it.
	requireTokens(t, "Content-Type: multipart/mixed; boundary=absent\n\nshown anyway\n", []string{"body:shown", "body:anyway"}, []string{"attachment-type:multipart/mixed"})
}

func TestTokenizeReadsTextWhateverItsCharsetLabel(t *testing.T) {
	for _, label := range []string{"utf-8", "iso-8859-1", "us-ascii", "x-unknown", "gb2312"} {
		requireTokens(t, "Content-Type: text/plain; charset="+label+"\n\ngrüße from café\n", []string{"body:grüße", "body:café", "charset:" + label}, nil)
		requireTokens(t, "Content-Type: text/plain; charset="+label+"\n\ngr\xfc\xdfe from caf\xe9\n", []string{"body:grüße", "body:café"}, nil)
	}
	// A word that mixes both encodings keeps each character, and bytes of another charset are the same token in each message.
	requireTokens(t, "Content-Type: text/plain; charset=koi8-r\n\ncaf\xe9é \xf0\xd2\xc9\xd7\xc5\xd4\n", []string{"body:caféé", "body:ðòé×åô"}, nil)
	requireTokens(t, "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n"+base64.StdEncoding.EncodeToString([]byte("encoded grüße"))+"\n",
		[]string{"body:encoded", "body:grüße"}, nil)
	// Malformed base64 gives the text before the malformed byte, and the standard library's reader of quoted-printable passes a malformed escape on.
	requireTokens(t, "Content-Transfer-Encoding: base64\n\n"+base64.StdEncoding.EncodeToString([]byte("first second third"))+"\n!!!!\n"+base64.StdEncoding.EncodeToString([]byte("fourth"))+"\n",
		[]string{"body:first", "body:second", "body:third"}, []string{"body:fourth"})
	requireTokens(t, "Content-Transfer-Encoding: quoted-printable\n\nfirst=20second =ZZ third\n", []string{"body:first", "body:second", "body:=zz", "body:third"}, nil)
}

func TestTokenizeBoundsWhatItReads(t *testing.T) {
	// The words of four mebibytes of base64 are distinct, and the tokenizer reads the first tokenizedBytes of the message.
	var text strings.Builder
	for number := 0; text.Len() < 3<<20; number++ {
		fmt.Fprintf(&text, "word%d ", number)
	}
	started := time.Now()
	tokens := requireTokens(t, "Subject: large\nContent-Transfer-Encoding: base64\n\n"+base64.StdEncoding.EncodeToString([]byte(text.String()))+"\n", []string{"subject:large", "body:word0", "body:word998"}, []string{"body:word999"})
	if len(tokens) != messageTokens || time.Since(started) > 5*time.Second {
		t.Errorf("the tokenizer returned %d tokens after %v", len(tokens), time.Since(started))
	}
	// A To field of commas is the slowest message of this size that the tests of the tokenizer found.
	started = time.Now()
	if tokens := tokenize([]byte("To: "+strings.Repeat(",", tokenizedBytes)+"\r\n\r\n"), serverName); len(tokens) != 0 || time.Since(started) > 5*time.Second {
		t.Errorf("the tokenizer returned %d tokens after %v", len(tokens), time.Since(started))
	}
	// The second word begins before the first tokenizedBytes end and ends after them.
	requireTokens(t, "\n"+strings.Repeat("a ", tokenizedBytes/2-6)+"within beyond\n", []string{"body:within", "body:bey"}, []string{"body:beyond"})
	requireTokens(t, "Subject: "+strings.Repeat("x", 13)+" "+strings.Repeat("ü", 12)+" "+strings.Repeat("y", 127)+" ab\nTo: "+strings.Repeat("l", tokenBytes)+"@example.org\n\n",
		[]string{"subject-long:x10", "subject:" + strings.Repeat("ü", 12), "subject-long:y120", "to-domain:example.org"}, []string{"subject:ab", "to-address:" + strings.Repeat("l", tokenBytes) + "@example.org"})
}

func TestTokenizeReducesHTMLToItsShownTextAndItsLinks(t *testing.T) {
	links := ""
	for number := range 2 * messageTokens {
		links += fmt.Sprintf(`<a href="http://host%d.example.com/path">link</a>`, number)
	}
	tokens := requireTokens(t, `Content-Type: text/html; charset=utf-8

<html><head><style>body { color: stylesheet }</style><script>var scripted = 1;</script></head>
<body><!-- commented words -->Vi<b></b>ag<!-- split -->ra and<br>broken<p>paragraph</p>one<td>cell</td>
&lt;escaped&gt; caf&eacute;&nbsp;nonbreaking &#104;ttp://numeric.example.net/
<a href="https://User:Secret@Shop.Example.ORG:8443/buy?now">visible.example.com</a>
<a href='HTTP://203.0.113.9/'>address</a> <img src="https://images.cdn.example.net/pixel.gif">
<div style="display:none">concealed</div>
<!-- unclosed comment
`+links, []string{"body:viagra", "body:and", "body:broken", "body:paragraph", "body:one", "body:cell", "body:<escaped>", "body:café", "body:nonbreaking",
		"url:shop.example.org", "url:example.org", "url:203.0.113.9", "url:images.cdn.example.net", "url:example.net", "url:numeric.example.net", "url:host0.example.com", "url:example.com",
		"body:concealed", "charset:utf-8"},
		[]string{"body:stylesheet", "body:scripted", "body:commented", "body:words", "body:split", "url:user", "url:user:secret@shop.example.org:8443", "body:andbroken", "body:onecell"})
	if len(tokens) != messageTokens {
		t.Errorf("the message has %d tokens", len(tokens))
	}
	// Text outside of an HTML part keeps its marks.
	requireTokens(t, "Content-Type: text/plain\n\n1 <b>bold</b> http://plain.example.org:80/x\n", []string{"body:<b>bold</b>", "url:plain.example.org"}, nil)
}

func TestTokenizeAMessageOfOneImage(t *testing.T) {
	tokens := requireTokens(t, `From: sender@example.org
To: me@example.org
Content-Type: image/png; name="offer.png"
Content-Transfer-Encoding: base64

iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==
`, nil, nil)
	if expected := []string{"from-address:sender@example.org", "from-domain:example.org", "to-address:me@example.org", "to-domain:example.org", "attachment-name:offer", "attachment-name:png", "attachment-type:image/png"}; !slices.Equal(tokens, expected) {
		t.Errorf("the tokens are %q in place of %q", tokens, expected)
	}
}

// FuzzTokenize requires of each message at most messageTokens tokens, each once, in valid UTF-8,
// and within tokenBytes.
func FuzzTokenize(fuzzer *testing.F) {
	fuzzer.Add([]byte("Subject: =?utf-8?B?Z3LDvMOfZQ==?=\r\nFrom: a <b@example.org>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<a href=3D\"http://u@h.example.org:1/\">x</a><!-- c\r\n--b\r\nContent-Type: image/png; name=\"a.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b--\r\n"))
	fuzzer.Add([]byte("Authentication-Results: mail.example.org; spf=pass smtp.mailfrom=example.org; dmarc=fail header.from=example.org\r\nFrom: \xff\xfe@example.org\r\n\r\n\xe9\xc3\xa9 \x00"))
	fuzzer.Fuzz(func(t *testing.T, content []byte) {
		tokens := tokenize(content, serverName)
		held := map[string]bool{}
		for _, token := range tokens {
			if held[token] || !utf8.ValidString(token) || len(token) > tokenBytes || len(tokens) > messageTokens {
				t.Fatalf("the %d tokens of %q hold %q", len(tokens), content, token)
			}
			held[token] = true
		}
	})
}
