package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"regexp"
	"strings"
	"unicode/utf8"
)

// The tokenizer reads the first tokenizedBytes of a message and returns at most messageTokens
// tokens, each of at most tokenBytes.
const (
	tokenizedBytes = 1 << 18
	messageTokens  = 1000
	tokenBytes     = 64
)

// textOf reads each byte sequence that is valid UTF-8 as its character and every other byte as
// the character of ISO-8859-1, so the text is the same whatever charset its label names.
func textOf(encoded []byte) string {
	var text strings.Builder
	for len(encoded) > 0 {
		character, size := utf8.DecodeRune(encoded)
		if character == utf8.RuneError && size == 1 {
			character = rune(encoded[0])
		}
		text.WriteRune(character)
		encoded = encoded[size:]
	}
	return text.String()
}

// tokenize returns the tokens of a message, each once, in the order of the message. An
// Authentication-Results field counts only under the identifier of the server's own hostname.
func tokenize(content []byte, hostname string) []string {
	root := parseEntity(content[:min(len(content), tokenizedBytes)], "text/plain", 0)
	var tokens []string
	held := map[string]bool{}
	add := func(tag, text string) {
		token := tag + ":" + text
		if len(tokens) < messageTokens && len(token) <= tokenBytes && !held[token] {
			held[token] = true
			tokens = append(tokens, token)
		}
	}
	words := func(tag, text string) {
		for _, word := range strings.Fields(strings.ToLower(text)) {
			switch length := utf8.RuneCountInString(word); {
			case length < 3:
			case length <= 12:
				add(tag, word)
			default:
				// A longer word counts by its first character and its length in tens.
				first, _ := utf8.DecodeRuneInString(word)
				add(tag+"-long", fmt.Sprintf("%c%d", first, length/10*10))
			}
		}
	}
	// decoded returns a header value with its encoded words (RFC 2047) of any charset decoded as
	// textOf reads them, or as it stands where they are malformed.
	decoded := func(value string) string {
		value = textOf([]byte(value))
		decoder := mime.WordDecoder{CharsetReader: func(_ string, encoded io.Reader) (io.Reader, error) {
			content, err := io.ReadAll(encoded)
			return strings.NewReader(textOf(content)), err
		}}
		if text, err := decoder.DecodeHeader(value); err == nil {
			return text
		}
		return value
	}

	from, fromFound := fromAddress(root.fields)
	for _, field := range root.fields {
		switch field.name {
		case "authentication-results":
			identifier, results, wellFormed := parseAuthenticationResults(field.value)
			if !wellFormed || !strings.EqualFold(identifier, hostname) {
				continue
			}
			for _, reported := range results {
				add("authentication", reported.method+"="+reported.result)
				if fromFound {
					add("authentication", strings.ToLower(from[strings.LastIndex(from, "@")+1:])+" "+reported.method+"="+reported.result)
				}
			}
		case "subject":
			words("subject", decoded(field.value))
		case "from", "to", "cc":
			entries, _ := addressList(field.value)
			for _, entry := range entries {
				words(field.name+"-name", entry.name)
				if entry.host != "" {
					add(field.name+"-address", strings.ToLower(entry.mailbox+"@"+entry.host))
					add(field.name+"-domain", strings.ToLower(entry.host))
				}
			}
		}
	}

	var walk func(part entity)
	walk = func(part entity) {
		for _, child := range part.children {
			walk(child)
		}
		if len(part.children) > 0 {
			return
		}
		_, disposition, _ := mime.ParseMediaType(firstField(part.fields, "content-disposition"))
		// A file name's punctuation parts its words, so the extension is a word of its own.
		words("attachment-name", strings.Map(func(character rune) rune {
			if strings.ContainsRune("._-()[]", character) {
				return ' '
			}
			return character
		}, decoded(cmp.Or(disposition["filename"], part.parameters["name"]))))
		// A multipart or message entity without children is one whose parts the grammar hides, and a client may show its text.
		if mainType, _, _ := strings.Cut(part.mediaType, "/"); mainType != "text" && mainType != "multipart" && mainType != "message" {
			add("attachment-type", part.mediaType)
			return
		}
		// A decoder that meets a malformed byte has returned the text before it.
		body := part.body
		switch strings.ToLower(firstField(part.fields, "content-transfer-encoding")) {
		case "base64":
			body, _ = io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(body)))
		case "quoted-printable":
			body, _ = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		}
		if charset := part.parameters["charset"]; charset != "" {
			add("charset", strings.ToLower(charset))
		}
		text := textOf(body)
		shown := text
		if part.mediaType == "text/html" {
			// A browser leaves out a comment, a script, and a style sheet, and breaks the line at some tags.
			// Every other tag leaves without a space, so a tag inside a word keeps the word whole.
			shown = regexp.MustCompile(`(?is)<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>`).ReplaceAllString(shown, "")
			shown = regexp.MustCompile(`(?i)</?(p|br|div|td|th|tr|li|table|h[1-6]|blockquote)\b[^>]*>`).ReplaceAllString(shown, " ")
			shown = html.UnescapeString(regexp.MustCompile(`(?s)<[^\s<>][^>]*>`).ReplaceAllString(shown, ""))
		}
		words("body", shown)
		for _, authority := range regexp.MustCompile(`(?i)https?://([^\s/?#"'<>\\]+)`).FindAllStringSubmatch(html.UnescapeString(text), -1) {
			// The host stands after the user's name and before the port.
			host, _, _ := strings.Cut(authority[1][strings.LastIndex(authority[1], "@")+1:], ":")
			host = strings.ToLower(host)
			add("url", host)
			if labels := strings.Split(host, "."); len(labels) > 2 && net.ParseIP(host) == nil {
				add("url", strings.Join(labels[len(labels)-2:], "."))
			}
		}
	}
	walk(root)
	return tokens
}
