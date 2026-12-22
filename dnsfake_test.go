package main

import (
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// serveDNS answers DNS queries over UDP at the address as the name servers of the fake deSEC
// account: "ns." under the zone as each zone's name server, 127.0.0.1 as each name's address, and
// the account's TXT RRsets. It returns the port that it listens on.
func serveDNS(t *testing.T, account *fakeDesec, address string) string {
	listener, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for packet := make([]byte, 1500); ; {
			length, client, err := listener.ReadFrom(packet)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(packet[:length]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
			header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 1}
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true})
			builder.StartQuestions()
			builder.Question(question)
			builder.StartAnswers()
			account.stateMutex.Lock()
			zone, subname, found := zoneOf(slices.Collect(func(yield func(string) bool) {
				for held := range account.zones {
					if !yield(held) {
						return
					}
				}
			}), name)
			switch {
			case question.Type == dnsmessage.TypeA:
				builder.AResource(header, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
			case question.Type == dnsmessage.TypeNS && found && subname == "":
				builder.NSResource(header, dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns." + zone + ".")})
			case question.Type == dnsmessage.TypeTXT && found:
				for _, rrset := range account.zones[zone] {
					for _, record := range rrset.Records {
						if rrset.Subname == subname && rrset.Type == "TXT" {
							builder.TXTResource(header, dnsmessage.TXTResource{TXT: []string{txtContent(record)}})
						}
					}
				}
			}
			account.stateMutex.Unlock()
			if answer, err := builder.Finish(); err == nil {
				listener.WriteTo(answer, client)
			}
		}
	}()
	_, port, _ := net.SplitHostPort(listener.LocalAddr().String())
	return port
}
