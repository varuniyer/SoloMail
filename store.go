package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A store holds the mailboxes of a data directory, each a directory of the mailbox's name. It opens
// each mailbox once, so one mailbox value guards the state of its directory. Each new mailbox takes
// a UIDVALIDITY above newestUIDValidity, the largest one that the store has seen.
type store struct {
	directory         string
	mailboxesMutex    sync.Mutex
	mailboxes         map[string]*mailbox
	newestUIDValidity uint32
}

// queueName is the one directory of the data directory that holds something other than a mailbox.
const queueName = "queue"

// specialUse gives the attribute of RFC 6154 for the name of each mailbox that carries one.
var specialUse = map[string]string{"Archive": `\Archive`, "Drafts": `\Drafts`, "Junk": `\Junk`, "Sent": `\Sent`, "Trash": `\Trash`}

// openStore opens each mailbox that the data directory holds, and it creates the INBOX and each
// mailbox that carries a special-use attribute.
func openStore(directory string) (*store, error) {
	opened := &store{directory: directory, mailboxes: map[string]*mailbox{}}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	names := append(slices.Collect(maps.Keys(specialUse)), "INBOX")
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != queueName {
			names = append(names, entry.Name())
		}
	}
	for _, name := range names {
		if _, err := opened.mailbox(name); err != nil {
			return nil, err
		}
	}
	return opened, nil
}

// mailbox returns the mailbox of the name, which it creates on the first use of a new name.
func (s *store) mailbox(name string) (*mailbox, error) {
	s.mailboxesMutex.Lock()
	defer s.mailboxesMutex.Unlock()
	if opened, found := s.mailboxes[name]; found {
		return opened, nil
	}
	opened, err := openMailbox(filepath.Join(s.directory, name), max(uint32(time.Now().Unix()), s.newestUIDValidity+1))
	if err == nil {
		s.mailboxes[name] = opened
		s.newestUIDValidity = max(s.newestUIDValidity, opened.state.UIDValidity)
	}
	return opened, err
}

// createWithAncestors opens the mailbox of the name and each mailbox above it, so a client that
// lists level by level finds it.
func (s *store) createWithAncestors(name string) error {
	for end := 0; end <= len(name); end++ {
		if end == len(name) || name[end] == '.' {
			if _, err := s.mailbox(name[:end]); err != nil {
				return err
			}
		}
	}
	return nil
}

// existing leaves a name without a mailbox as it is, where mailbox creates one.
func (s *store) existing(name string) (*mailbox, bool) {
	s.mailboxesMutex.Lock()
	defer s.mailboxesMutex.Unlock()
	opened, found := s.mailboxes[name]
	return opened, found
}

// A mailbox is a directory that holds a state file and one file per message, named by the UID in
// decimal. stateMutex guards every field, changes counts the flag changes in memory, and each
// watcher is the channel of an IMAP session, which gets a value after each change.
type mailbox struct {
	directory  string
	stateMutex sync.Mutex
	state      mailboxState
	changes    uint64
	watchers   map[chan struct{}]bool
}

// A storedMessage is what a mailbox's state holds of one message: its UID, its IMAP flags, the time that
// IMAP reports as its internal date, and the size of its file in bytes. changes is the mailbox's
// count of changes at the last change of the flags, which the state file leaves out.
type storedMessage struct {
	UID          uint32
	Flags        []string
	InternalDate time.Time
	Size         int64
	changes      uint64
}

// A mailboxState holds the UIDVALIDITY that IMAP reports for the mailbox, the UID that its next
// message takes, and its messages in the order of their UIDs.
type mailboxState struct {
	UIDValidity uint32
	NextUID     uint32
	Messages    []storedMessage
}

// temporaryPrefix begins the name of a file that a rename has yet to give its lasting name.
const temporaryPrefix = ".temporary-"

// openMailbox creates the directory and its state file where either is missing. A new mailbox takes
// the UIDVALIDITY of the argument. The state keeps the messages whose
// files the directory holds and gains each other file, with the file's modification time as its date.
func openMailbox(directory string, uidValidity uint32) (*mailbox, error) {
	opened := &mailbox{directory: directory, watchers: map[chan struct{}]bool{}}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(opened.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		opened.state, err = mailboxState{UIDValidity: uidValidity, NextUID: 1}, nil
	} else if err == nil {
		err = json.Unmarshal(content, &opened.state)
	}
	if err != nil {
		return nil, err
	}
	listed := map[string]storedMessage{}
	for _, stored := range opened.state.Messages {
		listed[strconv.FormatUint(uint64(stored.UID), 10)] = stored
	}
	opened.state.Messages = nil
	for _, entry := range entries {
		stored, found := listed[entry.Name()]
		uid, err := strconv.ParseUint(entry.Name(), 10, 32)
		switch {
		// A temporary file is what an earlier process left of an unfinished delivery.
		case strings.HasPrefix(entry.Name(), temporaryPrefix):
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return nil, err
			}
			continue
		case found:
		case err == nil && strconv.FormatUint(uid, 10) == entry.Name() && uid > 0:
			info, err := entry.Info()
			if err != nil {
				return nil, err
			}
			stored = storedMessage{UID: uint32(uid), InternalDate: info.ModTime(), Size: info.Size()}
		default:
			continue
		}
		opened.state.Messages = append(opened.state.Messages, stored)
		opened.state.NextUID = max(opened.state.NextUID, stored.UID+1)
	}
	slices.SortFunc(opened.state.Messages, func(first, second storedMessage) int { return cmp.Compare(first.UID, second.UID) })
	return opened, opened.saveState()
}

func (m *mailbox) statePath() string {
	return filepath.Join(m.directory, ".solomail.json")
}

// messagePath names the file that holds the message with the UID.
func (m *mailbox) messagePath(uid uint32) string {
	return filepath.Join(m.directory, strconv.FormatUint(uint64(uid), 10))
}

func (m *mailbox) saveState() error {
	err := saveJSON(m.statePath(), m.state)
	m.notify()
	return err
}

// notify skips a watcher whose channel is full.
func (m *mailbox) notify() {
	for watcher := range m.watchers {
		select {
		case watcher <- struct{}{}:
		default:
		}
	}
}

// find returns the place of the message with the UID in the state's messages, or the place where
// a message with that UID would stand.
func (m *mailbox) find(uid uint32) (int, bool) {
	return slices.BinarySearchFunc(m.state.Messages, uid, func(stored storedMessage, uid uint32) int { return cmp.Compare(stored.UID, uid) })
}

// saveJSON replaces the file with the value's JSON through a rename and returns once the disk holds
// the new content under the file's name.
func saveJSON(path string, value any) error {
	content, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), temporaryPrefix)
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := writeAndSync(temporary, bytes.NewReader(content)); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

// deliver stores the content as a new message with the flags and the internal date, and returns
// its UID once the disk holds the file under that name.
func (m *mailbox) deliver(content io.Reader, flags []string, internalDate time.Time) (uint32, error) {
	temporary, err := os.CreateTemp(m.directory, temporaryPrefix)
	if err != nil {
		return 0, err
	}
	// The removal finds nothing once a rename has given the file its UID.
	defer os.Remove(temporary.Name())
	if err := writeAndSync(temporary, content); err != nil {
		return 0, err
	}
	info, err := os.Stat(temporary.Name())
	if err != nil {
		return 0, err
	}
	m.stateMutex.Lock()
	defer m.stateMutex.Unlock()
	uid := m.state.NextUID
	return uid, m.add([]string{temporary.Name()}, []storedMessage{{Flags: flags, InternalDate: internalDate, Size: info.Size()}})
}

// add gives each temporary file of the directory the next UID as its name, for the message at the
// same place, while the caller holds stateMutex. The state file gains the messages before the files
// take their names, so an addition that stops between the two steps leaves UIDs that stay unused.
func (m *mailbox) add(temporaryFileNames []string, added []storedMessage) error {
	held := len(m.state.Messages)
	for index := range added {
		added[index].UID = m.state.NextUID
		m.state.NextUID++
	}
	m.state.Messages = append(m.state.Messages, added...)
	err := m.saveState()
	for index, temporary := range temporaryFileNames {
		if err == nil {
			err = os.Rename(temporary, m.messagePath(added[index].UID))
		}
	}
	if err != nil {
		// The next opening drops what the state file may hold of these messages.
		m.state.Messages = m.state.Messages[:held]
		return err
	}
	return syncDirectory(m.directory)
}

func writeAndSync(file *os.File, content io.Reader) error {
	defer file.Close()
	if _, err := io.Copy(file, content); err != nil {
		return err
	}
	return file.Sync()
}

// syncDirectory has the disk take the directory's entries, which keeps a rename across a power loss.
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
