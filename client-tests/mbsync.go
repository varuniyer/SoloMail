package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// mePassword is the password of meServer's one user.
const mePassword = "a-password-of-the-test"

// imapPort is the IMAP port of meServer, which the mbsync and imaptest tests share.
const imapPort = "9931"

// meServer starts the solomail whose one mailbox the IMAP tests use, with imapPort as its IMAP port.
func meServer(solomail, work string) (*serverGroup, error) {
	running, err := newServers(solomail, work)
	if err != nil {
		return nil, err
	}
	// The IMAP tests only read and change the mailbox, so the relay is a closed port.
	err = running.serve("me", mePassword, nil, "-listen", "127.0.0.1:2528", "-submission-listen", "127.0.0.1:4653",
		"-imap-listen", "127.0.0.1:"+imapPort, "-data-directory", work+"/data", "-hostname", "mail.example.org", "-recipients", "me@example.org",
		"-relay", "localhost:1", "-relay-user", "unused", "-relay-password", work+"/me-password", "-dkim-domain", "example.org")
	if err == nil {
		err = running.await(imapPort)
	}
	if err != nil {
		running.stop()
	}
	return running, err
}

// message reads a file without the X-TUID lines that mbsync adds and without its final line ends.
func message(name string) (string, error) {
	content, err := os.ReadFile(name)
	var kept []string
	for _, line := range strings.SplitAfter(string(content), "\n") {
		if !strings.HasPrefix(line, "X-TUID: ") {
			kept = append(kept, line)
		}
	}
	return strings.TrimRight(strings.Join(kept, ""), "\n"), err
}

// onlyFile returns the one file that matches pattern.
func onlyFile(pattern string) (string, error) {
	found, err := files(pattern)
	if err == nil && len(found) != 1 {
		err = fmt.Errorf("%s matches %d files in place of one", pattern, len(found))
	}
	if err != nil {
		return "", err
	}
	return found[0], nil
}

// mbsync synchronizes two Maildir trees with solomail through isync's mbsync, and fails unless a message, a mailbox,
// a flag, and a deletion that one tree gains each reach the server's data directory and the other tree.
func mbsync(solomail, work string) error {
	running, err := meServer(solomail, work)
	if err != nil {
		return err
	}
	defer running.stop()
	// synchronize takes the name of the tree that mbsync synchronizes with the server.
	synchronize := func(tree string) error {
		configuration := strings.Join([]string{"IMAPAccount server", "Host localhost", "Port " + imapPort, "User me", "Pass " + mePassword,
			"SSLType IMAPS", "CertificateFile " + work + "/certificate.pem", "",
			"IMAPStore server", "Account server", "", "MaildirStore tree", "Path " + work + "/" + tree + "/", "Inbox " + work + "/" + tree + "/INBOX", "SubFolders Verbatim", "",
			"Channel both", "Far :server:", "Near :tree:", "Patterns *", "Create Both", "Expunge Both", "SyncState *"}, "\n") + "\n"
		if err := os.WriteFile(work+"/mbsyncrc", []byte(configuration), 0o600); err != nil {
			return err
		}
		return run(nil, "mbsync", "--config", work+"/mbsyncrc", "--all", "--quiet")
	}
	for _, directory := range []string{"first/INBOX/cur", "first/INBOX/new", "first/INBOX/tmp", "first/Lists/Go/cur", "first/Lists/Go/new", "first/Lists/Go/tmp", "second"} {
		if err := os.MkdirAll(work+"/"+directory, 0o755); err != nil {
			return err
		}
	}
	toInbox := "From: someone@example.com\nTo: me@example.org\nSubject: to the INBOX\n\nA line of text.\n"
	toMailboxBelow := "From: list@example.com\nSubject: to a mailbox below another\n\nA second line.\n"
	if err := errors.Join(os.WriteFile(work+"/first/INBOX/new/1.example", []byte(toInbox), 0o644),
		os.WriteFile(work+"/first/Lists/Go/new/2.example", []byte(toMailboxBelow), 0o644)); err != nil {
		return err
	}
	// expect fails unless the file holds the sent message, without its carriage returns where the server stored it.
	expect := func(name, sent string, stored bool) error {
		found, err := message(name)
		if stored {
			found = strings.TrimRight(strings.ReplaceAll(found, "\r", ""), "\n")
		}
		if err == nil && found != strings.TrimRight(sent, "\n") {
			err = fmt.Errorf("%s holds %q", name, found)
		}
		return err
	}

	// mbsync adds an X-TUID field to each message that it sends, and the server keeps each line's CRLF.
	// The first connection of each run goes to ::1, where the refused connection makes mbsync report an error.
	if err := synchronize("first"); err != nil {
		return err
	}
	if err := errors.Join(expect(work+"/data/INBOX/1", toInbox, true), expect(work+"/data/Lists.Go/1", toMailboxBelow, true)); err != nil {
		return err
	}
	if err := synchronize("second"); err != nil {
		return err
	}
	inbox, err := onlyFile(work + "/second/INBOX/*/*")
	if err != nil {
		return err
	}
	below, err := onlyFile(work + "/second/Lists/Go/*/*")
	if err != nil {
		return err
	}
	if err := errors.Join(expect(inbox, toInbox, false), expect(below, toMailboxBelow, false), requireDirectories(work+"/second/Archive", work+"/first/Trash")); err != nil {
		return err
	}

	// The second tree marks its INBOX's message as seen and flagged, which Maildir writes in the file's name.
	if err := os.Rename(inbox, work+"/second/INBOX/cur/"+strings.SplitN(filepath.Base(inbox), ":", 2)[0]+":2,FS"); err != nil {
		return err
	}
	if err := synchronize("second"); err != nil {
		return err
	}
	if err := requireMatches(work+"/data/INBOX/.solomail.json", `"Flags":\["\\\\Flagged","\\\\Seen"\]`); err != nil {
		return err
	}
	if err := synchronize("first"); err != nil {
		return err
	}
	flagged, err := files(work + "/first/INBOX/cur/*:2,FS")
	if err != nil {
		return err
	}
	if len(flagged) == 0 {
		return errors.New("no message of the first tree's INBOX has the flags")
	}

	// The first tree deletes the message of the mailbox below another.
	deleted, err := files(work + "/first/Lists/Go/*/*")
	if err != nil {
		return err
	}
	if len(deleted) == 0 {
		return errors.New("the first tree holds no message of the mailbox below another")
	}
	for _, name := range deleted {
		if err := os.Remove(name); err != nil {
			return err
		}
	}
	if err := synchronize("first"); err != nil {
		return err
	}
	if err := requireEntries(work + "/data/Lists.Go"); err != nil {
		return err
	}
	if err := synchronize("second"); err != nil {
		return err
	}
	err = filepath.WalkDir(work+"/second/Lists/Go", func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() && strings.Contains(entry.Name(), "example") {
			err = errors.New("the second tree kept " + path)
		}
		return err
	})
	if err != nil {
		return err
	}
	if err := requireEntries(work+"/data/INBOX", "1"); err != nil {
		return err
	}
	fmt.Println("mbsync carried a message, a mailbox, two flags, and a deletion between two Maildir trees through the server")
	return nil
}
