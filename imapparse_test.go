package main

import (
	"strings"
	"testing"
)

// FuzzParseCommand requires parseCommand to return for every line and literal, with a tag and
// arguments of one type each where it takes the command as well formed.
func FuzzParseCommand(fuzzer *testing.F) {
	for _, seed := range []string{
		"t LOGIN me password", `t LOGIN "me" "pass \"word\\"`, "t UID FETCH 1:*,3 (FLAGS BODY.PEEK[HEADER.FIELDS (From To)]<0.10>)", "t APPEND INBOX (\\Seen) {5+}", "t SEARCH OR (NOT SEEN) ((1:2))",
		"t STORE 1 +FLAGS.SILENT \\Deleted", `t LIST (SPECIAL-USE) "" "*" RETURN (CHILDREN)`, "t", "", " ", "t (", "t )", `t "`, "t {", "t x{1}", "t BODY[", strings.Repeat("(", listDepth+2),
	} {
		fuzzer.Add(seed, "abc", " after)")
	}
	fuzzer.Fuzz(func(t *testing.T, line, literal, afterLiteral string) {
		commands := [][2][]string{{{line}, nil}}
		if literalMarker.MatchString(line) {
			commands = append(commands, [2][]string{{line, afterLiteral}, {literal}})
		}
		for _, command := range commands {
			tag, _, arguments, wellFormed := parseCommand(command[0], command[1])
			var check func(items []argument, depth int)
			check = func(items []argument, depth int) {
				for _, item := range items {
					if item.list != nil && (item.isString || item.text != "") || depth > listDepth {
						t.Errorf("%q has the argument %+v at depth %d", command, item, depth)
					}
					check(item.list, depth+1)
				}
			}
			if check(arguments, 0); wellFormed && (tag == "" || strings.ContainsAny(tag, " \r\n")) {
				t.Errorf("%q has the tag %q", command, tag)
			}
		}
	})
}
