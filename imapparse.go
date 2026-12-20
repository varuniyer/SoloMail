package main

import (
	"fmt"
	"strconv"
	"strings"
)

// An argument is one item of an IMAP command: an atom's text, a string's content, or the items of
// a parenthesized list. A list is a slice other than nil, and isString marks a quoted string or a literal.
type argument struct {
	text     string
	isString bool
	list     []argument
}

// listDepth is the number of parenthesized lists that a command may nest.
const listDepth = 20

// parseCommand reads a command from its lines, where each line but the last ends with the
// "{count}" of a literal and the literal at the same place follows it. It returns the tag of a
// command whose arguments are outside of the grammar, and the verb in upper case, with "UID " before it where the client wrote UID.
func parseCommand(lines, literals []string) (tag, verb string, arguments []argument, wellFormed bool) {
	tag, line, _ := strings.Cut(lines[0], " ")
	for _, character := range []byte(tag) {
		if character <= ' ' || character > '~' || strings.IndexByte(`(){%*"\+`, character) >= 0 {
			return "", "", nil, false
		}
	}
	verb, line, _ = strings.Cut(line, " ")
	if verb = strings.ToUpper(verb); verb == "UID" {
		verb, line, _ = strings.Cut(line, " ")
		verb = "UID " + strings.ToUpper(verb)
	}
	if tag == "" || strings.ContainsAny(verb, `(){"`) {
		return "", "", nil, false
	}
	// The last item of open is the list in progress, and its first item holds the command's arguments.
	open := [][]argument{{}}
	lineIndex := 0
	for {
		line = strings.TrimLeft(line, " ")
		if line == "" {
			return tag, verb, open[0], lineIndex == len(lines)-1 && len(open) == 1
		}
		innermost := &open[len(open)-1]
		switch line[0] {
		case '(':
			if len(open) > listDepth {
				return tag, verb, nil, false
			}
			open = append(open, []argument{})
			line = line[1:]
		case ')':
			if len(open) == 1 {
				return tag, verb, nil, false
			}
			open = open[:len(open)-1]
			open[len(open)-1] = append(open[len(open)-1], argument{list: *innermost})
			line = line[1:]
		case '"':
			var content strings.Builder
			end := 1
			for ; end < len(line) && line[end] != '"'; end++ {
				// A backslash stands before a quote or a backslash alone.
				if line[end] == '\\' {
					if end++; end == len(line) || line[end] != '"' && line[end] != '\\' {
						return tag, verb, nil, false
					}
				}
				content.WriteByte(line[end])
			}
			if end >= len(line) {
				return tag, verb, nil, false
			}
			*innermost = append(*innermost, argument{text: content.String(), isString: true})
			line = line[end+1:]
		case '{':
			// The reader took this marker for a literal's, because the marker ends the line.
			if lineIndex >= len(literals) || !literalMarker.MatchString(line) || literalMarker.FindStringIndex(line)[0] != 0 {
				return tag, verb, nil, false
			}
			*innermost = append(*innermost, argument{text: literals[lineIndex], isString: true})
			lineIndex++
			line = lines[lineIndex]
		default:
			// An atom runs to a space or a parenthesis, and a section in brackets belongs to it whole.
			end := 0
			for end < len(line) && strings.IndexByte(` ()`, line[end]) < 0 {
				if line[end] == '"' || line[end] == '{' {
					return tag, verb, nil, false
				}
				if closing := strings.IndexByte(line[end:], ']'); line[end] == '[' && closing > 0 {
					end += closing
				}
				end++
			}
			*innermost = append(*innermost, argument{text: line[:end]})
			line = line[end:]
		}
	}
}

// A numberRange is one range of a sequence set. An end that the set writes as "*" is the largest
// number in use, which firstIsLargest and lastIsLargest tell.
type numberRange struct {
	first, last                   uint32
	firstIsLargest, lastIsLargest bool
}

// parseSet reads a sequence set such as "1,3:5,7:*".
func parseSet(text string) ([]numberRange, bool) {
	var set []numberRange
	for _, element := range strings.Split(text, ",") {
		first, last, isRange := strings.Cut(element, ":")
		if !isRange {
			last = first
		}
		var ends [2]uint32
		for index, end := range []string{first, last} {
			number, err := strconv.ParseUint(end, 10, 32)
			if end != "*" && (err != nil || number == 0 || end[0] == '+') {
				return nil, false
			}
			ends[index] = uint32(number)
		}
		set = append(set, numberRange{ends[0], ends[1], first == "*", last == "*"})
	}
	return set, true
}

// inSet tells whether the set names the number, where largest is the largest number in use.
func inSet(set []numberRange, number, largest uint32) bool {
	for _, element := range set {
		// A range such as "7:*" names the largest number even where that number is below 7.
		first, last := element.first, element.last
		if element.firstIsLargest {
			first = largest
		}
		if element.lastIsLargest {
			last = largest
		}
		if number >= min(first, last) && number <= max(first, last) {
			return true
		}
	}
	return false
}

// formatSet writes increasing numbers as a sequence set with a range for each run.
func formatSet(numbers []uint32) string {
	var set strings.Builder
	for index := 0; index < len(numbers); index++ {
		first := index
		for index+1 < len(numbers) && numbers[index+1] == numbers[index]+1 {
			index++
		}
		if set.Len() > 0 {
			set.WriteByte(',')
		}
		set.WriteString(strconv.FormatUint(uint64(numbers[first]), 10))
		if index > first {
			set.WriteString(":" + strconv.FormatUint(uint64(numbers[index]), 10))
		}
	}
	return set.String()
}

// imapString writes the text as an IMAP quoted string, or as a literal where the text holds a byte
// that a quoted string of IMAP4rev1 leaves out.
func imapString(text string) string {
	for _, character := range []byte(text) {
		if character == '\r' || character == '\n' || character == 0 || character >= 0x80 {
			return fmt.Sprintf("{%d}\r\n%s", len(text), text)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}
