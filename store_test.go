package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func TestConcurrentDeliveriesTakeDistinctUIDs(t *testing.T) {
	opened, err := openMailbox(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	const deliveries = 20
	uids := make([]uint32, deliveries)
	var group sync.WaitGroup
	for index := range uids {
		group.Go(func() {
			uid, err := opened.deliver(strings.NewReader("message "+strconv.Itoa(index)), nil, time.Now())
			if err != nil {
				t.Error(err)
			}
			uids[index] = uid
		})
	}
	group.Wait()
	seen := map[uint32]bool{}
	for index, uid := range uids {
		if uid == 0 || seen[uid] || uid >= opened.state.NextUID {
			t.Errorf("delivery %d took UID %d, with next UID %d and taken UIDs %v", index, uid, opened.state.NextUID, seen)
		}
		seen[uid] = true
		content, err := os.ReadFile(opened.messagePath(uid))
		if err != nil || string(content) != "message "+strconv.Itoa(index) {
			t.Errorf("UID %d holds %q, %v", uid, content, err)
		}
	}
}

func TestReopenedMailboxKeepsItsUIDs(t *testing.T) {
	directory := t.TempDir()
	var uids [2]uint32
	var states [2]mailboxState
	for index := range uids {
		opened, err := openMailbox(directory, 1)
		if err != nil {
			t.Fatal(err)
		}
		if uids[index], err = opened.deliver(strings.NewReader("message"), nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		states[index] = opened.state
	}
	if uids[1] <= uids[0] {
		t.Errorf("the second delivery took UID %d after UID %d", uids[1], uids[0])
	}
	if states[0].UIDValidity == 0 || states[1].UIDValidity != states[0].UIDValidity {
		t.Errorf("UIDVALIDITY went from %d to %d", states[0].UIDValidity, states[1].UIDValidity)
	}
}

func TestFailedDeliveryLeavesNoFile(t *testing.T) {
	opened, err := openMailbox(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	before := opened.state
	failure := errors.New("the reader failed")
	if _, err := opened.deliver(iotest.ErrReader(failure), nil, time.Now()); !errors.Is(err, failure) {
		t.Fatalf("deliver returned %v", err)
	}
	if !reflect.DeepEqual(opened.state, before) {
		t.Errorf("the state went from %+v to %+v", before, opened.state)
	}
	entries, err := os.ReadDir(opened.directory)
	if err != nil || len(entries) != 1 {
		t.Errorf("the mailbox holds %v, %v", entries, err)
	}
}

func TestOpeningRemovesUnfinishedDeliveries(t *testing.T) {
	directory := t.TempDir()
	opened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := opened.deliver(strings.NewReader("a kept message"), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// A delivery that stops before its rename leaves a file like these two.
	for _, name := range []string{".temporary-123", ".temporary-456"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("a part of a message"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{".solomail.json", "1"}) {
		t.Errorf("the reopened mailbox holds %v", names)
	}
	if before, after := opened.state, reopened.state; after.UIDValidity != before.UIDValidity || after.NextUID != before.NextUID || len(after.Messages) != 1 || after.Messages[0].UID != uid {
		t.Errorf("the state went from %+v to %+v", before, after)
	}
	if content, err := os.ReadFile(reopened.messagePath(uid)); err != nil || string(content) != "a kept message" {
		t.Errorf("UID %d holds %q, %v", uid, content, err)
	}
}

func TestStateKeepsFlagsDatesAndSizesAcrossOpenings(t *testing.T) {
	directory := t.TempDir()
	opened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	received := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.FixedZone("", 3600))
	if _, err := opened.deliver(strings.NewReader("a flagged message"), []string{`\Seen`, "$Forwarded"}, received); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.deliver(strings.NewReader("a second message"), nil, received.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	reopened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	messages := reopened.state.Messages
	if len(messages) != 2 || messages[0].UID != 1 || !slices.Equal(messages[0].Flags, []string{`\Seen`, "$Forwarded"}) || !messages[0].InternalDate.Equal(received) || messages[0].Size != int64(len("a flagged message")) ||
		messages[1].UID != 2 || len(messages[1].Flags) != 0 || !messages[1].InternalDate.Equal(received.Add(time.Hour)) {
		t.Errorf("the reopened mailbox holds %+v", messages)
	}
}

func TestOpeningMatchesTheStateWithTheFiles(t *testing.T) {
	directory := t.TempDir()
	opened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := opened.deliver(strings.NewReader("a message"), []string{`\Flagged`}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	// The state lists UID 2 without a file, and the directory holds UID 7 without an entry.
	if err := os.Remove(opened.messagePath(2)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opened.messagePath(7), []byte("an unlisted message"), 0o600); err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(opened.messagePath(7), modified, modified); err != nil {
		t.Fatal(err)
	}
	// These names are no UID in decimal, so they stay files that the state leaves out.
	for _, name := range []string{"07", "0", "name"} {
		if err := os.WriteFile(filepath.Join(directory, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := openMailbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	messages := reopened.state.Messages
	if len(messages) != 3 || messages[0].UID != 1 || messages[1].UID != 3 || !slices.Equal(messages[1].Flags, []string{`\Flagged`}) ||
		messages[2].UID != 7 || !messages[2].InternalDate.Equal(modified) || messages[2].Size != int64(len("an unlisted message")) || reopened.state.NextUID != 8 {
		t.Errorf("the reopened mailbox holds %+v with next UID %d", messages, reopened.state.NextUID)
	}
}
