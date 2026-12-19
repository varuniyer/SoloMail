package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
// and a state file. The mutex admits one UID reservation at a time.
type mailbox struct {
	directory string
	mutex     sync.Mutex
}

// A mailboxState is the content of a mailbox's state file: the UIDVALIDITY that IMAP reports for
// the mailbox and the UID that its next message takes.
type mailboxState struct {
	UIDValidity uint32
	NextUID     uint32
}

// temporaryPrefix begins the name of a file that a rename has yet to give its lasting name.
const temporaryPrefix = ".temporary-"

// openMailbox creates the directory and its state file where either is missing. A new mailbox takes
// the time of its creation, in seconds, as its UIDVALIDITY. A temporary file that an earlier
// process left behind goes, because the store opens a mailbox before it writes to it.
func openMailbox(directory string) (*mailbox, error) {
	opened := &mailbox{directory: directory}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), temporaryPrefix) {
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return nil, err
			}
		}
	}
	_, err = opened.loadState()
	if errors.Is(err, fs.ErrNotExist) {
		err = opened.saveState(mailboxState{UIDValidity: uint32(time.Now().Unix()), NextUID: 1})
	}
	return opened, err
}

func (m *mailbox) statePath() string {
	return filepath.Join(m.directory, ".imaild.json")
}

// messagePath names the file that holds the message with the UID.
func (m *mailbox) messagePath(uid uint32) string {
	return filepath.Join(m.directory, strconv.FormatUint(uint64(uid), 10))
}

func (m *mailbox) loadState() (mailboxState, error) {
	var state mailboxState
	content, err := os.ReadFile(m.statePath())
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(content, &state)
}

func (m *mailbox) saveState(state mailboxState) error {
	return saveJSON(m.statePath(), state)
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

// deliver stores the message as a new file and returns its UID once the disk holds the file under
// that name. It reserves the UID in the state file before the file takes its name, so a delivery
// that stops between the two steps leaves a UID that stays unused.
func (m *mailbox) deliver(message io.Reader) (uint32, error) {
	temporary, err := os.CreateTemp(m.directory, temporaryPrefix)
	if err != nil {
		return 0, err
	}
	// The removal finds nothing once the rename below has given the file its UID.
	defer os.Remove(temporary.Name())
	if err := writeAndSync(temporary, message); err != nil {
		return 0, err
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	state, err := m.loadState()
	if err != nil {
		return 0, err
	}
	uid := state.NextUID
	state.NextUID++
	if err := m.saveState(state); err != nil {
		return 0, err
	}
	if err := os.Rename(temporary.Name(), m.messagePath(uid)); err != nil {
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
