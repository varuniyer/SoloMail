package main

import (
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

// comparedMessages are the messages that both servers of a comparison hold: a plain one, one
// whose header fields need decoding, and one with nested parts and a message as a part.
var comparedMessages = []string{
	testMessage,
	"From: =?utf-8?q?J=C3=BCrgen?= <juergen@example.com>\r\nTo: Me <me@example.org>, other@example.net\r\nCc: third@example.net\r\n" +
		"Reply-To: replies@example.com\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?= to all\r\nDate: Thu, 05 Mar 2026 10:00:00 -0500\r\n" +
		"Message-ID: <2@example.com>\r\nIn-Reply-To: <1@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=C3=BC=C3=9Fe\r\nfrom the second message.\r\n",
	"From: sender@example.com\r\nTo: me@example.org\r\nSubject: parts\r\nDate: Fri, 06 Mar 2026 12:30:00 +0000\r\nMessage-ID: <3@example.com>\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\nA preamble.\r\n" +
		"--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n" +
		"--inner\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nThe plain alternative.\r\n" +
		"--inner\r\nContent-Type: text/html; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n<p>The HTML alternative.</p>\r\n--inner--\r\n" +
		"--outer\r\nContent-Type: application/octet-stream; name=data.bin\r\nContent-Disposition: attachment; filename=data.bin\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <part@example.com>\r\nContent-Description: some bytes\r\n\r\nAAECAwQ=\r\n" +
		"--outer\r\nContent-Type: message/rfc822\r\n\r\nFrom: inner@example.com\r\nTo: me@example.org\r\nSubject: carried\r\nDate: Mon, 02 Mar 2026 08:00:00 +0000\r\n\r\nThe carried message's text.\r\n" +
		"--outer--\r\nAn epilogue.\r\n",
}

// imapClients returns a go-imap client of a new solomail and one of go-imap's own server in memory,
// each logged in and with the compared messages in its selected INBOX.
func imapClients(t *testing.T) [2]*imapclient.Client {
	_, address, encryption := startIMAP(t)
	memory := imapmemserver.New()
	user := imapmemserver.NewUser(testUser, testPassword)
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	memory.AddUser(user)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reference := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memory.NewSession(), nil, nil
		},
		Caps:         imap.CapSet{imap.CapIMAP4rev1: {}},
		InsecureAuth: true,
	})
	go reference.Serve(listener)
	t.Cleanup(func() { reference.Close() })
	var clients [2]*imapclient.Client
	if clients[0], err = imapclient.DialTLS(address, &imapclient.Options{TLSConfig: encryption}); err != nil {
		t.Fatal(err)
	}
	if clients[1], err = imapclient.DialInsecure(listener.Addr().String(), nil); err != nil {
		t.Fatal(err)
	}
	for _, client := range clients {
		t.Cleanup(func() { client.Close() })
		if err := client.Login(testUser, testPassword).Wait(); err != nil {
			t.Fatal(err)
		}
		for index, content := range comparedMessages {
			appending := client.Append("INBOX", int64(len(content)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagSeen, imap.FlagFlagged, "$Forwarded"}[:index], Time: time.Date(2026, time.March, 10+index, 9, 0, 0, 0, time.UTC)})
			if _, err := appending.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
			if err := appending.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := appending.Wait(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := client.Select("INBOX", nil).Wait(); err != nil {
			t.Fatal(err)
		}
	}
	return clients
}

func TestFetchAnswersLikeGoIMAP(t *testing.T) {
	clients := imapClients(t)
	options := &imap.FetchOptions{Envelope: true, Flags: true, InternalDate: true, RFC822Size: true, UID: true, BodyStructure: &imap.FetchItemBodyStructure{Extended: true}}
	for _, section := range []imap.FetchItemBodySection{
		{}, {Specifier: imap.PartSpecifierHeader}, {Specifier: imap.PartSpecifierText}, {Peek: true, Partial: &imap.SectionPartial{Offset: 10, Size: 20}},
		{Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"Subject", "to"}}, {Specifier: imap.PartSpecifierHeader, HeaderFieldsNot: []string{"Subject", "to"}},
		{Part: []int{1}}, {Part: []int{1}, Specifier: imap.PartSpecifierMIME}, {Part: []int{1, 2}}, {Part: []int{1, 2}, Specifier: imap.PartSpecifierMIME}, {Part: []int{2}},
		{Part: []int{3}}, {Part: []int{3}, Specifier: imap.PartSpecifierHeader}, {Part: []int{3}, Specifier: imap.PartSpecifierText}, {Part: []int{3, 1}},
		{Part: []int{3}, Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"From"}}, {Part: []int{4}}, {Part: []int{1, 3}},
	} {
		// A fetch that peeks leaves the flags alone, so both servers report the flags of the APPEND.
		section.Peek = true
		options.BodySection = append(options.BodySection, &section)
	}
	var fetched [2][]*imapclient.FetchMessageBuffer
	for index, client := range clients {
		var err error
		if fetched[index], err = client.Fetch(imap.SeqSet{{Start: 1, Stop: 0}}, options).Collect(); err != nil {
			t.Fatal(err)
		}
	}
	if len(fetched[0]) != len(comparedMessages) || len(fetched[1]) != len(comparedMessages) {
		t.Fatalf("the servers answered for %d and %d messages", len(fetched[0]), len(fetched[1]))
	}
	for index, answered := range fetched[0] {
		reference := fetched[1][index]
		if !reflect.DeepEqual(answered.Envelope, reference.Envelope) {
			t.Errorf("message %d has the envelope\n%+v\nin place of\n%+v", index+1, answered.Envelope, reference.Envelope)
		}
		if structure, expected := fmt.Sprintf("%#v", describeStructure(answered.BodyStructure)), fmt.Sprintf("%#v", describeStructure(reference.BodyStructure)); structure != expected {
			t.Errorf("message %d has the body structure\n%s\nin place of\n%s", index+1, structure, expected)
		}
		// go-imap's server keeps a message's flags in a map, so their order differs from run to run.
		slices.Sort(answered.Flags)
		slices.Sort(reference.Flags)
		if !slices.Equal(answered.Flags, reference.Flags) || !answered.InternalDate.Equal(reference.InternalDate) || answered.RFC822Size != reference.RFC822Size || answered.UID != reference.UID || answered.SeqNum != reference.SeqNum {
			t.Errorf("message %d has %v, %v, %d, %d, %d in place of %v, %v, %d, %d, %d", index+1, answered.Flags, answered.InternalDate, answered.RFC822Size, answered.UID, answered.SeqNum,
				reference.Flags, reference.InternalDate, reference.RFC822Size, reference.UID, reference.SeqNum)
		}
		for sectionIndex, section := range answered.BodySection {
			if expected := reference.BodySection[sectionIndex]; string(section.Bytes) != string(expected.Bytes) {
				t.Errorf("message %d has in section %+v\n%q\nin place of\n%q", index+1, options.BodySection[sectionIndex], section.Bytes, expected.Bytes)
			}
		}
	}
}

// describeStructure writes a body structure with each part's fields, so two structures compare as text.
func describeStructure(structure imap.BodyStructure) string {
	switch structure := structure.(type) {
	case *imap.BodyStructureSinglePart:
		description := fmt.Sprintf("%s/%s %v %q %q %s %d", strings.ToLower(structure.Type), strings.ToLower(structure.Subtype), structure.Params, structure.ID, structure.Description, strings.ToLower(structure.Encoding), structure.Size)
		if structure.Text != nil {
			description += fmt.Sprintf(" lines %d", structure.Text.NumLines)
		}
		if structure.MessageRFC822 != nil {
			description += fmt.Sprintf(" message %+v [%s] lines %d", structure.MessageRFC822.Envelope, describeStructure(structure.MessageRFC822.BodyStructure), structure.MessageRFC822.NumLines)
		}
		if structure.Extended != nil && structure.Extended.Disposition != nil {
			description += fmt.Sprintf(" disposition %+v", structure.Extended.Disposition)
		}
		return description
	case *imap.BodyStructureMultiPart:
		description := "multipart/" + strings.ToLower(structure.Subtype) + " " + fmt.Sprint(structure.Extended.Params)
		for _, child := range structure.Children {
			description += " [" + describeStructure(child) + "]"
		}
		return description
	}
	return "no structure"
}

func TestSearchAnswersLikeGoIMAP(t *testing.T) {
	clients := imapClients(t)
	day := func(number int) time.Time { return time.Date(2026, time.March, number, 0, 0, 0, 0, time.UTC) }
	for _, criteria := range []imap.SearchCriteria{
		{}, {SeqNum: []imap.SeqSet{{{Start: 2, Stop: 0}}}}, {UID: []imap.UIDSet{{{Start: 1, Stop: 2}}}},
		{Since: day(11)}, {Before: day(11)}, {Since: day(11), Before: day(12)}, {SentSince: day(5)}, {SentBefore: day(6)},
		{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: "PARTS"}}}, {Header: []imap.SearchCriteriaHeaderField{{Key: "Cc", Value: ""}}},
		{Header: []imap.SearchCriteriaHeaderField{{Key: "From", Value: "example.com"}, {Key: "To", Value: "other"}}},
		{Body: []string{"alternative"}}, {Text: []string{"carried"}}, {Text: []string{"example.net"}}, {Body: []string{"message-id"}},
		{Flag: []imap.Flag{imap.FlagSeen}}, {NotFlag: []imap.Flag{imap.FlagSeen}}, {Flag: []imap.Flag{"$Forwarded"}}, {Flag: []imap.Flag{imap.FlagSeen, imap.FlagFlagged}},
		{Larger: 200}, {Smaller: 200}, {Not: []imap.SearchCriteria{{Flag: []imap.Flag{imap.FlagFlagged}}}},
		{Or: [][2]imap.SearchCriteria{{{Smaller: 200}, {Flag: []imap.Flag{"$Forwarded"}}}}},
		{Not: []imap.SearchCriteria{{Or: [][2]imap.SearchCriteria{{{SeqNum: []imap.SeqSet{{{Start: 1, Stop: 1}}}}, {Text: []string{"carried"}}}}}}},
	} {
		var found [2][]uint32
		for index, client := range clients {
			data, err := client.Search(&criteria, nil).Wait()
			if err != nil {
				t.Fatalf("the search for %+v failed: %v", criteria, err)
			}
			found[index] = data.AllSeqNums()
		}
		if !slices.Equal(found[0], found[1]) {
			t.Errorf("the search for %+v found %v in place of %v", criteria, found[0], found[1])
		}
	}
}
