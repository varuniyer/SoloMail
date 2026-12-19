package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

func TestConcurrentDeliveriesTakeDistinctUIDs(t *testing.T) {
	opened, err := openMailbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const deliveries = 20
	uids := make([]uint32, deliveries)
	var group sync.WaitGroup
	for index := range uids {
		group.Go(func() {
			uid, err := opened.deliver(strings.NewReader("message " + strconv.Itoa(index)))
			if err != nil {
				t.Error(err)
			}
			uids[index] = uid
		})
	}
	group.Wait()
	state, err := opened.loadState()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	for index, uid := range uids {
		if uid == 0 || seen[uid] || uid >= state.NextUID {
			t.Errorf("delivery %d took UID %d, with next UID %d and taken UIDs %v", index, uid, state.NextUID, seen)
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
		opened, err := openMailbox(directory)
		if err != nil {
			t.Fatal(err)
		}
		if uids[index], err = opened.deliver(strings.NewReader("message")); err != nil {
			t.Fatal(err)
		}
		if states[index], err = opened.loadState(); err != nil {
			t.Fatal(err)
		}
	}
	if uids[1] <= uids[0] {
		t.Errorf("the second delivery took UID %d after UID %d", uids[1], uids[0])
	}
	if states[0].UIDValidity == 0 || states[1].UIDValidity != states[0].UIDValidity {
		t.Errorf("UIDVALIDITY went from %d to %d", states[0].UIDValidity, states[1].UIDValidity)
	}
}

func TestFailedDeliveryLeavesNoFile(t *testing.T) {
	opened, err := openMailbox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	before, err := opened.loadState()
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("the reader failed")
	if _, err := opened.deliver(iotest.ErrReader(failure)); !errors.Is(err, failure) {
		t.Fatalf("deliver returned %v", err)
	}
	after, err := opened.loadState()
	if err != nil || after != before {
		t.Errorf("the state went from %+v to %+v, %v", before, after, err)
	}
	entries, err := os.ReadDir(opened.directory)
	if err != nil || len(entries) != 1 {
		t.Errorf("the mailbox holds %v, %v", entries, err)
	}
}

func TestOpeningRemovesUnfinishedDeliveries(t *testing.T) {
	directory := t.TempDir()
	opened, err := openMailbox(directory)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := opened.deliver(strings.NewReader("a kept message"))
	if err != nil {
		t.Fatal(err)
	}
	// A delivery that stops before its rename leaves a file like these two.
	for _, name := range []string{".temporary-123", ".temporary-456"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("a part of a message"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := opened.loadState()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := openMailbox(directory)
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
	if !slices.Equal(names, []string{".imaild.json", "1"}) {
		t.Errorf("the reopened mailbox holds %v", names)
	}
	after, err := reopened.loadState()
	if err != nil || after != before {
		t.Errorf("the state went from %+v to %+v, %v", before, after, err)
	}
	if content, err := os.ReadFile(reopened.messagePath(uid)); err != nil || string(content) != "a kept message" {
		t.Errorf("UID %d holds %q, %v", uid, content, err)
	}
}
