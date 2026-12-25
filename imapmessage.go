package main

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// An entity is a message or one MIME part of it: the bytes of its header with the empty line, the bytes
// of its body, its header fields, its media type in lower case with the type's parameters, and
// its child entities. A message/rfc822 entity has the message that it carries as its one child.
type entity struct {
	header, body []byte
	fields       []headerField
	mediaType    string
	parameters   map[string]string
	children     []entity
}

// entityDepth is the number of entities that parseEntity reads inside one another. An entity
// below that depth is one without children. entityCount is the number of entities that it reads
// of one message, past which it leaves parts out.
const (
	entityDepth = 20
	entityCount = 1000
)

// parseEntity reads a message, whose header may name no media type, which then is the default type.
func parseEntity(content []byte, defaultType string) entity {
	left := entityCount - 1
	return parseEntityAt(content, defaultType, 0, &left)
}

// parseEntityAt reads an entity at the depth, and left counts the entities that it may still read.
func parseEntityAt(content []byte, defaultType string, depth int, left *int) entity {
	fields, body, _ := splitHeader(content)
	if bytes.HasPrefix(body, []byte("\r\n")) {
		body = body[2:]
	} else if bytes.HasPrefix(body, []byte("\n")) {
		body = body[1:]
	}
	parsed := entity{header: content[:len(content)-len(body)], body: body, fields: fields, mediaType: defaultType}
	for _, field := range fields {
		if mediaType, parameters, _ := mime.ParseMediaType(field.value); field.name == "content-type" && strings.Contains(mediaType, "/") {
			parsed.mediaType, parsed.parameters = mediaType, parameters
			break
		}
	}
	boundary := parsed.parameters["boundary"]
	child := func(content []byte, childType string) {
		if *left > 0 {
			*left--
			parsed.children = append(parsed.children, parseEntityAt(content, childType, depth+1, left))
		}
	}
	switch {
	case depth == entityDepth:
	case parsed.mediaType == "message/rfc822":
		child(body, "text/plain")
	case strings.HasPrefix(parsed.mediaType, "multipart/") && boundary != "":
		childType := "text/plain"
		if parsed.mediaType == "multipart/digest" {
			childType = "message/rfc822"
		}
		// begun is where the part in progress starts while inPart holds.
		begun, inPart := 0, false
		for offset := 0; offset < len(body) && *left > 0; {
			next := len(body)
			if lineEnd := bytes.IndexByte(body[offset:], '\n'); lineEnd >= 0 {
				next = offset + lineEnd + 1
			}
			if afterDelimiter, delimits := bytes.CutPrefix(body[offset:next], []byte("--"+boundary)); delimits {
				afterDelimiter = bytes.TrimRight(afterDelimiter, " \t\r\n")
				if len(afterDelimiter) == 0 || string(afterDelimiter) == "--" {
					if inPart {
						// The line break before a delimiter belongs to the delimiter (RFC 2046 section 5.1.1).
						child(bytes.TrimSuffix(bytes.TrimSuffix(body[begun:offset], []byte("\n")), []byte("\r")), childType)
					}
					begun, inPart = next, len(afterDelimiter) == 0
					if !inPart {
						break
					}
				}
			}
			offset = next
		}
		if inPart {
			child(body[begun:], childType)
		}
	}
	return parsed
}

// section returns the bytes that a section specifier of FETCH names (RFC 3501 section 6.4.5), which
// are empty for an entity that the message lacks, and false for a specifier outside of the grammar.
func (root entity) section(specifier string) ([]byte, bool) {
	var numbers []int
	for specifier != "" && specifier[0] >= '0' && specifier[0] <= '9' {
		digits, afterNumber, _ := strings.Cut(specifier, ".")
		number, err := strconv.Atoi(digits)
		if err != nil || number == 0 || len(numbers) == entityDepth {
			return nil, false
		}
		numbers, specifier = append(numbers, number), afterNumber
	}
	name, names, _ := strings.Cut(specifier, " ")
	name = strings.ToUpper(name)
	headerNames, isList := strings.CutPrefix(names, "(")
	headerNames, closed := strings.CutSuffix(headerNames, ")")
	listsNames := name == "HEADER.FIELDS" || name == "HEADER.FIELDS.NOT"
	if !slices.Contains([]string{"", "HEADER", "TEXT", "MIME", "HEADER.FIELDS", "HEADER.FIELDS.NOT"}, name) || name == "MIME" && len(numbers) == 0 ||
		listsNames != (isList && closed) || !listsNames && names != "" {
		return nil, false
	}
	// The part is the part that the numbers name, and the message is the one whose header and
	// text the specifier's name selects: the whole message, or the one that a message/rfc822 part carries.
	part, message := root, &root
	for index, number := range numbers {
		if index > 0 && part.mediaType == "message/rfc822" && len(part.children) == 1 {
			part = part.children[0]
		}
		if len(part.children) > 0 && part.mediaType != "message/rfc822" {
			if number > len(part.children) {
				return nil, true
			}
			part = part.children[number-1]
		} else if number != 1 {
			return nil, true
		}
		message = nil
		if part.mediaType == "message/rfc822" && len(part.children) == 1 {
			message = &part.children[0]
		}
	}
	switch {
	case name == "" && len(numbers) == 0:
		return slices.Concat(root.header, root.body), true
	case name == "":
		return part.body, true
	case name == "MIME":
		return part.header, true
	case message == nil:
		return nil, true
	case name == "HEADER":
		return message.header, true
	case name == "TEXT":
		return message.body, true
	}
	var selected []byte
	for _, field := range message.fields {
		if slices.ContainsFunc(strings.Fields(strings.ReplaceAll(headerNames, `"`, "")), func(headerName string) bool { return strings.EqualFold(headerName, field.name) }) == (name == "HEADER.FIELDS") {
			selected = append(selected, field.bytes...)
		}
	}
	return append(selected, "\r\n"...), true
}

// firstField returns the value of the first field of the name without the space around it, or
// the empty string where the fields hold none.
func firstField(fields []headerField, name string) string {
	for _, field := range fields {
		if field.name == name {
			return strings.TrimSpace(field.value)
		}
	}
	return ""
}

// nstring writes the first field of the name as a string, or NIL for an empty value.
func nstring(fields []headerField, name string) string {
	if value := firstField(fields, name); value != "" {
		return imapString(value)
	}
	return "NIL"
}

// A listedAddress is one entry of an address field's list. A group adds an entry with groupStart
// and its name as the mailbox before its members and an entry with groupEnd after them. name is
// the display name as RFC 2047 decodes it, and route is the route of the obsolete form.
type listedAddress struct {
	name, route, mailbox, host string
	groupStart, groupEnd       bool
}

// commentOrSpaceAtAt matches a comment without a comment inside it, and an "@" with white space
// on one side, which is the match's one submatch that holds text.
var commentOrSpaceAtAt = regexp.MustCompile(`\([^()]*\)|\s+(@)|(@)\s+`)

// addressList returns the entries of an address field's value, and whether each part of the value
// between its commas is an address that net/mail reads, a part of a group, or a comment alone.
func addressList(value string) (entries []listedAddress, wellFormed bool) {
	// A group is its name before a colon, its members, and a semicolon, outside of each
	// imapString string, comment, and pair of brackets.
	start, nesting, inString := 0, 0, false
	value += ","
	wellFormed = true
	for position := 0; position < len(value); position++ {
		switch character := value[position]; {
		case character == '\\':
			position++
		case character == '"':
			inString = !inString
		case inString:
		case strings.IndexByte("(<[", character) >= 0:
			nesting++
		case strings.IndexByte(")>]", character) >= 0:
			nesting--
		case nesting > 0:
		case character == ':':
			entries = append(entries, listedAddress{mailbox: strings.Trim(strings.TrimSpace(value[start:position]), `"`), groupStart: true})
			start = position + 1
		case character == ',' || character == ';':
			// net/mail reads an address once the route of its obsolete form is gone, as in
			// "<@a.example:user@b.example>" (RFC 5322 section 4.4).
			single, route := value[start:position], ""
			if found := regexp.MustCompile(`<(@[^:<>"]*):`).FindStringSubmatch(single); found != nil {
				single, route = strings.Replace(single, found[0], "<", 1), found[1]
			}
			address, err := mail.ParseAddress(single)
			// net/mail reads an address with a comment or white space beside its "@" once they are
			// gone, as in "<user (comment)@ example.org>". The loop removes a comment inside a comment.
			for bare := single; err != nil; {
				shorter := commentOrSpaceAtAt.ReplaceAllString(bare, "$1$2")
				if shorter == bare {
					wellFormed = wellFormed && strings.TrimSpace(bare) == ""
					break
				}
				bare = shorter
				address, err = mail.ParseAddress(bare)
			}
			if err == nil {
				atSignIndex := strings.LastIndex(address.Address, "@")
				entries = append(entries, listedAddress{name: address.Name, route: route, mailbox: address.Address[:max(atSignIndex, 0)], host: address.Address[atSignIndex+1:]})
			}
			if character == ';' {
				entries = append(entries, listedAddress{groupEnd: true})
			}
			start = position + 1
		}
	}
	// A string or a pair of brackets that stays open keeps the value's last part from the loop's parts.
	return entries, wellFormed && start == len(value)
}

// imapEnvelope writes the ENVELOPE of a message with the header fields (RFC 3501 section 7.4.2). A
// field that the header lacks, and an address field that holds no address list, is NIL.
func imapEnvelope(fields []headerField) string {
	// addresses writes the first field of the name that holds an entry of an address list, and
	// tells whether the fields hold one. A group's name and its end are entries without a host.
	addresses := func(name string) (string, bool) {
		for _, field := range fields {
			entries, _ := addressList(field.value)
			if field.name != name || len(entries) == 0 {
				continue
			}
			var list strings.Builder
			for _, entry := range entries {
				personal, route := "NIL", "NIL"
				if entry.name != "" {
					personal = imapString(mime.QEncoding.Encode("utf-8", entry.name))
				}
				if entry.route != "" {
					route = imapString(entry.route)
				}
				switch {
				case entry.groupStart:
					fmt.Fprintf(&list, "(NIL NIL %s NIL)", imapString(entry.mailbox))
				case entry.groupEnd:
					list.WriteString("(NIL NIL NIL NIL)")
				default:
					fmt.Fprintf(&list, "(%s %s %s %s)", personal, route, imapString(entry.mailbox), imapString(entry.host))
				}
			}
			return "(" + list.String() + ")", true
		}
		return "NIL", false
	}
	// The sender and the reply address of a message that names none are its author (RFC 3501 section 7.4.2).
	var lists [6]string
	for index, name := range []string{"from", "sender", "reply-to", "to", "cc", "bcc"} {
		list, present := addresses(name)
		if !present && (name == "sender" || name == "reply-to") {
			list = lists[0]
		}
		lists[index] = list
	}
	return fmt.Sprintf("(%s %s %s %s %s %s %s %s %s %s)", nstring(fields, "date"), nstring(fields, "subject"), lists[0], lists[1], lists[2],
		lists[3], lists[4], lists[5], nstring(fields, "in-reply-to"), nstring(fields, "message-id"))
}

// bodyStructure writes the BODYSTRUCTURE of the entity, or its BODY without the extension data
// (RFC 3501 section 7.4.2).
func bodyStructure(part entity, extended bool) string {
	// parameterList writes parameters as IMAP writes a list of names and values.
	parameterList := func(parameters map[string]string) string {
		list := ""
		for _, name := range slices.Sorted(maps.Keys(parameters)) {
			list += " " + imapString(name) + " " + imapString(parameters[name])
		}
		if list == "" {
			return "NIL"
		}
		return "(" + list[1:] + ")"
	}
	disposition := "NIL"
	if name, parameters, _ := mime.ParseMediaType(firstField(part.fields, "content-disposition")); name != "" {
		disposition = "(" + imapString(name) + " " + parameterList(parameters) + ")"
	}
	mainType, subtype, _ := strings.Cut(part.mediaType, "/")
	if mainType == "multipart" && len(part.children) > 0 {
		structure := "("
		for _, child := range part.children {
			structure += bodyStructure(child, extended)
		}
		structure += " " + imapString(subtype)
		if extended {
			structure += " " + parameterList(part.parameters) + " " + disposition + " NIL NIL"
		}
		return structure + ")"
	}
	lines := bytes.Count(part.body, []byte("\n"))
	structure := fmt.Sprintf("(%s %s %s %s %s %s %d", imapString(mainType), imapString(subtype), parameterList(part.parameters),
		nstring(part.fields, "content-id"), nstring(part.fields, "content-description"), imapString(cmp.Or(firstField(part.fields, "content-transfer-encoding"), "7BIT")), len(part.body))
	if part.mediaType == "message/rfc822" && len(part.children) == 1 {
		structure += fmt.Sprintf(" %s %s %d", imapEnvelope(part.children[0].fields), bodyStructure(part.children[0], extended), lines)
	} else if mainType == "text" {
		structure += " " + strconv.Itoa(lines)
	}
	if extended {
		structure += " NIL " + disposition + " NIL NIL"
	}
	return structure + ")"
}
