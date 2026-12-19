package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A store holds the mailboxes of a data directory, each a directory of the mailbox's name. It opens
// each mailbox once, so one mailbox value guards the UIDs of its directory.
type store struct {
	directory string
	mutex     sync.Mutex
	mailboxes map[string]*mailbox
}

// mailbox returns the mailbox of the name, which it creates on the first use of a new name.
func (s *store) mailbox(name string) (*mailbox, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if opened, found := s.mailboxes[name]; found {
		return opened, nil
	}
	opened, err := openMailbox(filepath.Join(s.directory, name))
	if err == nil {
		s.mailboxes[name] = opened
	}
	return opened, err
}

// A mailbox is a directory that holds one file per message, named by the message's UID in decimal,
// and a state file. The state is the state file's content, and the mutex guards both.
type mailbox struct {
	directory string
	mutex     sync.Mutex
	state     mailboxState
}

// A storedMessage is what a mailbox's state holds of one message: its UID, its IMAP flags, the time that
// IMAP reports as its internal date, and the size of its file in bytes.
type storedMessage struct {
	UID          uint32
	Flags        []string
	InternalDate time.Time
	Size         int64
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
// the time of its creation, in seconds, as its UIDVALIDITY. The state keeps the messages whose
// files the directory holds and gains each other file, with the file's modification time as its date.
func openMailbox(directory string) (*mailbox, error) {
	opened := &mailbox{directory: directory}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(opened.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		opened.state, err = mailboxState{UIDValidity: uint32(time.Now().Unix()), NextUID: 1}, nil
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
	return filepath.Join(m.directory, ".imaild.json")
}

// messagePath names the file that holds the message with the UID.
func (m *mailbox) messagePath(uid uint32) string {
	return filepath.Join(m.directory, strconv.FormatUint(uint64(uid), 10))
}

func (m *mailbox) saveState() error {
	return saveJSON(m.statePath(), m.state)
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
// its UID once the disk holds the file under that name. The state file gains the message before
// the file takes its name, so a delivery that stops between the two steps leaves a UID that stays unused.
func (m *mailbox) deliver(content io.Reader, flags []string, internalDate time.Time) (uint32, error) {
	temporary, err := os.CreateTemp(m.directory, temporaryPrefix)
	if err != nil {
		return 0, err
	}
	// The removal finds nothing once the rename below has given the file its UID.
	defer os.Remove(temporary.Name())
	if err := writeAndSync(temporary, content); err != nil {
		return 0, err
	}
	info, err := os.Stat(temporary.Name())
	if err != nil {
		return 0, err
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	uid := m.state.NextUID
	m.state.NextUID++
	m.state.Messages = append(m.state.Messages, storedMessage{uid, flags, internalDate, info.Size()})
	err = m.saveState()
	if err == nil {
		err = os.Rename(temporary.Name(), m.messagePath(uid))
	}
	if err != nil {
		// The next opening drops what the state file may hold of this message.
		m.state.Messages = m.state.Messages[:len(m.state.Messages)-1]
		return 0, err
	}
	return uid, syncDirectory(m.directory)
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
