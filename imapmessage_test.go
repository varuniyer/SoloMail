package main

import "testing"

func TestEntityOfAMultipartMessage(t *testing.T) {
	root := parseEntity([]byte("From: Someone <someone@example.com>\r\nSubject: two parts\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"+
		"--b\r\n\r\nA line of text.\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b--\r\n"), "text/plain", 0)
	if structure := bodyStructure(root, false); structure != `(("text" "plain" NIL NIL NIL "7BIT" 15 0)("application" "octet-stream" NIL NIL NIL "base64" 4) "mixed")` {
		t.Errorf("the body structure is %s", structure)
	}
	if envelope := imapEnvelope(root.fields); envelope != `(NIL "two parts" (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) (("Someone" NIL "someone" "example.com")) NIL NIL NIL NIL NIL)` {
		t.Errorf("the envelope is %s", envelope)
	}
	for specifier, expected := range map[string]string{
		"1": "A line of text.", "2": "AAAA", "2.MIME": "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n", "3": "",
		"HEADER.FIELDS (subject)": "Subject: two parts\r\n\r\n",
	} {
		if content, valid := root.section(specifier); !valid || string(content) != expected {
			t.Errorf("the section %s is %q, %v", specifier, content, valid)
		}
	}
	if _, valid := root.section("2.OTHER"); valid {
		t.Error("the section 2.OTHER is inside of the grammar")
	}
}
