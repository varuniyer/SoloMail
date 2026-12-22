package main

import (
	"regexp"
	"strings"
)

// An authenticationResult is one result of an Authentication-Results header (RFC 8601): a method
// like "spf", its result like "pass", and the properties that the result reports.
type authenticationResult struct {
	method     string
	result     string
	properties []authenticationProperty
}

// An authenticationProperty has a name like "smtp.mailfrom", or the name "reason", and a value.
type authenticationProperty struct {
	name  string
	value string
}

// tokenCharacters are the characters of a token (RFC 2045 section 5.1), for a regular expression's class.
const tokenCharacters = "!#$%&'*+\\-.0-9A-Z^_`a-z{|}~"

// formatAuthenticationResults returns the value of the Authentication-Results header that reports
// the results under the identifier.
func formatAuthenticationResults(identifier string, results []authenticationResult) string {
	quoted := func(value string) string {
		if regexp.MustCompile("^[" + tokenCharacters + "]+$").MatchString(value) {
			return value
		}
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
	}
	value := quoted(identifier)
	for _, reported := range results {
		value += "; " + reported.method + "=" + reported.result
		for _, property := range reported.properties {
			value += " " + property.name + "=" + quoted(property.value)
		}
	}
	return value
}

// An authenticationReader reads the rest of an Authentication-Results header's value one part at
// a time. It stays wellFormed until the grammar of RFC 8601 section 2.2 refuses a part.
type authenticationReader struct {
	rest       string
	wellFormed bool
}

// skipCFWS moves past white space and comments, which nest and hold quoted pairs (RFC 5322 section 3.2.2).
func (reader *authenticationReader) skipCFWS() {
	depth := 0
	for index := 0; ; index++ {
		switch {
		case index >= len(reader.rest):
			reader.rest, reader.wellFormed = "", reader.wellFormed && depth == 0
			return
		case reader.rest[index] == '(':
			depth++
		case depth > 0 && reader.rest[index] == ')':
			depth--
		case depth > 0 && reader.rest[index] == '\\':
			index++
		case depth == 0 && !strings.ContainsRune(" \t\r\n", rune(reader.rest[index])):
			reader.rest = reader.rest[index:]
			return
		}
	}
}

// take moves past the longest start of the rest that the pattern matches, which must hold a
// character, and returns it.
func (reader *authenticationReader) take(pattern *regexp.Regexp) string {
	taken := pattern.FindString(reader.rest)
	reader.rest, reader.wellFormed = reader.rest[len(taken):], reader.wellFormed && taken != ""
	return taken
}

// follows tells whether the character comes next, between any white space and comments, and
// moves past all of them where it does.
func (reader *authenticationReader) follows(character string) bool {
	reader.skipCFWS()
	rest, found := strings.CutPrefix(reader.rest, character)
	if found {
		reader.rest = rest
		reader.skipCFWS()
	}
	return found
}

var authenticationKeyword = regexp.MustCompile(`^[A-Za-z0-9-]+`)

// value takes a token or a quoted string, or an address around an "@" as a property may hold it,
// and returns it without the quotes and the backslashes of a quoted string.
func (reader *authenticationReader) value() string {
	taken := reader.take(regexp.MustCompile("^(\"([^\"\\\\\r\n]|\\\\.)*\"|[" + tokenCharacters + "@]+)"))
	if unquoted, quoted := strings.CutPrefix(taken, `"`); quoted {
		return regexp.MustCompile(`\\(.)`).ReplaceAllString(unquoted[:len(unquoted)-1], "$1")
	}
	return taken
}

// parseAuthenticationResults reads the value of an Authentication-Results header and returns the
// identifier of the server that wrote it and its results, which are empty where it reports "none".
func parseAuthenticationResults(value string) (identifier string, results []authenticationResult, wellFormed bool) {
	reader := &authenticationReader{rest: value, wellFormed: true}
	reader.skipCFWS()
	identifier = reader.value()
	reader.skipCFWS()
	if strings.HasPrefix(reader.rest, "1") {
		reader.rest = reader.rest[1:]
	}
	for reader.follows(";") {
		reported := authenticationResult{method: reader.take(authenticationKeyword)}
		if reported.method == "none" && !reader.follows("=") {
			return identifier, nil, reader.wellFormed && len(results) == 0 && reader.rest == ""
		}
		if reader.follows("/") {
			reader.wellFormed = reader.take(authenticationKeyword) == "1" && reader.wellFormed
		}
		reader.wellFormed = (reported.method == "none" || reader.follows("=")) && reader.wellFormed
		reported.result = reader.take(authenticationKeyword)
		for reader.skipCFWS(); reader.rest != "" && reader.rest[0] != ';' && reader.wellFormed; reader.skipCFWS() {
			name := reader.take(authenticationKeyword)
			if reader.follows(".") {
				name += "." + reader.take(authenticationKeyword)
			}
			reader.wellFormed = reader.follows("=") && (strings.Contains(name, ".") || name == "reason") && reader.wellFormed
			reported.properties = append(reported.properties, authenticationProperty{name, reader.value()})
		}
		results = append(results, reported)
	}
	return identifier, results, reader.wellFormed && len(results) > 0 && reader.rest == ""
}
