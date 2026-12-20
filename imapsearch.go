package main

import (
	"bytes"
	"mime"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A searchKey is one key of a SEARCH command (RFC 3501 section 6.4.4) under its name in upper case.
// The name "AND" joins the keys of a parenthesized list, and "SET" carries a sequence set.
type searchKey struct {
	name     string
	header   string
	text     string
	number   int64
	date     time.Time
	set      []numberRange
	children []searchKey
}

// parseSearchKey reads the key that begins the arguments and returns the arguments after it.
func parseSearchKey(arguments []argument, depth int) (searchKey, []argument, bool) {
	if len(arguments) == 0 || depth == listDepth {
		return searchKey{}, nil, false
	}
	first, rest := arguments[0], arguments[1:]
	key := searchKey{name: strings.ToUpper(first.text)}
	if first.list != nil {
		key.name = "AND"
		for remaining := first.list; len(remaining) > 0; {
			child, afterChild, wellFormed := parseSearchKey(remaining, depth+1)
			if !wellFormed {
				return key, nil, false
			}
			key.children, remaining = append(key.children, child), afterChild
		}
		return key, rest, len(key.children) > 0
	}
	// operands is the number of keys or of strings that follow the key's name.
	operands := 0
	switch key.name {
	case "ALL", "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "NEW", "OLD", "RECENT", "SEEN", "UNANSWERED", "UNDELETED", "UNDRAFT", "UNFLAGGED", "UNSEEN":
		return key, rest, !first.isString
	case "NOT":
		operands = 1
	case "OR":
		operands = 2
	}
	if operands > 0 {
		for range operands {
			child, afterChild, wellFormed := parseSearchKey(rest, depth+1)
			if !wellFormed {
				return key, nil, false
			}
			key.children, rest = append(key.children, child), afterChild
		}
		return key, rest, !first.isString
	}
	if set, isSet := parseSet(first.text); isSet && !first.isString {
		key.name, key.set = "SET", set
		return key, rest, true
	}
	if key.name == "HEADER" && len(rest) > 0 {
		key.header, rest = strings.ToLower(rest[0].text), rest[1:]
	}
	if len(rest) == 0 || rest[0].list != nil || first.isString {
		return key, nil, false
	}
	operand := rest[0].text
	key.text = strings.ToLower(operand)
	wellFormed := true
	switch key.name {
	case "BCC", "BODY", "CC", "FROM", "HEADER", "KEYWORD", "SUBJECT", "TEXT", "TO", "UNKEYWORD":
	case "BEFORE", "ON", "SINCE", "SENTBEFORE", "SENTON", "SENTSINCE":
		var err error
		key.date, err = time.Parse("2-Jan-2006", operand)
		wellFormed = err == nil
	case "LARGER", "SMALLER":
		var err error
		key.number, err = strconv.ParseInt(operand, 10, 64)
		wellFormed = err == nil && key.number >= 0
	case "UID":
		key.set, wellFormed = parseSet(operand)
	default:
		wellFormed = false
	}
	return key, rest[1:], wellFormed
}

// matches tells whether the key selects the message with the sequence number, which is one of
// count messages with UIDs up to largestUID. parsed returns the message's parts, and false for a
// message whose file is gone, which no key about the content matches.
func (key searchKey) matches(sequence, count, largestUID uint32, stored storedMessage, parsed func() (entity, bool)) bool {
	// day returns the date of the time in the time's own zone.
	day := func(moment time.Time) time.Time {
		return time.Date(moment.Year(), moment.Month(), moment.Day(), 0, 0, 0, 0, time.UTC)
	}
	// holdsText tells whether the field's value holds the key's text, as written or decoded (RFC 2047).
	holdsText := func(field headerField) bool {
		decoded, _ := new(mime.WordDecoder).DecodeHeader(field.value)
		return strings.Contains(strings.ToLower(field.value), key.text) || strings.Contains(strings.ToLower(decoded), key.text)
	}
	headerHolds := func(name string) bool {
		root, found := parsed()
		return found && slices.ContainsFunc(root.fields, func(field headerField) bool { return field.name == name && holdsText(field) })
	}
	// sent returns the date of the Date field.
	sent := func() (time.Time, bool) {
		root, found := parsed()
		for _, field := range root.fields {
			if moment, err := mail.ParseDate(field.value); found && field.name == "date" && err == nil {
				return day(moment), true
			}
		}
		return time.Time{}, false
	}
	switch key.name {
	case "ALL", "OLD":
		return true
	case "AND":
		return !slices.ContainsFunc(key.children, func(child searchKey) bool { return !child.matches(sequence, count, largestUID, stored, parsed) })
	case "OR":
		return slices.ContainsFunc(key.children, func(child searchKey) bool { return child.matches(sequence, count, largestUID, stored, parsed) })
	case "NOT":
		return !key.children[0].matches(sequence, count, largestUID, stored, parsed)
	case "SET":
		return inSet(key.set, sequence, count)
	case "UID":
		return inSet(key.set, stored.UID, largestUID)
	case "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "SEEN":
		return hasFlag(stored.Flags, `\`+key.name)
	case "UNANSWERED", "UNDELETED", "UNDRAFT", "UNFLAGGED", "UNSEEN":
		return !hasFlag(stored.Flags, `\`+key.name[2:])
	case "KEYWORD":
		return hasFlag(stored.Flags, key.text)
	case "UNKEYWORD":
		return !hasFlag(stored.Flags, key.text)
	case "LARGER":
		return stored.Size > key.number
	case "SMALLER":
		return stored.Size < key.number
	case "BEFORE":
		return day(stored.InternalDate).Before(key.date)
	case "ON":
		return day(stored.InternalDate).Equal(key.date)
	case "SINCE":
		return !day(stored.InternalDate).Before(key.date)
	case "SENTBEFORE":
		date, found := sent()
		return found && date.Before(key.date)
	case "SENTON":
		date, found := sent()
		return found && date.Equal(key.date)
	case "SENTSINCE":
		date, found := sent()
		return found && !date.Before(key.date)
	case "BCC", "CC", "FROM", "TO":
		root, found := parsed()
		return found && slices.ContainsFunc(root.fields, func(field headerField) bool {
			entries, wellFormed := addressList(field.value)
			switch {
			case field.name != strings.ToLower(key.name):
				return false
			case !wellFormed || len(entries) == 0:
				return holdsText(field)
			}
			// The key's text matches a group's name, and an address as "name <mailbox@host>".
			return slices.ContainsFunc(entries, func(entry listedAddress) bool {
				normalized := entry.mailbox
				if !entry.groupStart {
					normalized = entry.name + " <" + entry.mailbox + "@" + entry.host + ">"
				}
				return !entry.groupEnd && strings.Contains(strings.ToLower(normalized), key.text)
			})
		})
	case "SUBJECT":
		return headerHolds("subject")
	case "HEADER":
		return headerHolds(key.header)
	case "BODY":
		root, found := parsed()
		return found && bytes.Contains(bytes.ToLower(root.body), []byte(key.text))
	case "TEXT":
		root, found := parsed()
		return found && (bytes.Contains(bytes.ToLower(root.header), []byte(key.text)) || bytes.Contains(bytes.ToLower(root.body), []byte(key.text)))
	}
	// NEW and RECENT select a message with the \Recent flag, which this server gives to none.
	return false
}
