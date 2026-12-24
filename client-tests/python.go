package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func spamBayes(work string) error {
	if err := fetchSpamBayes(work + "/spambayes"); err != nil {
		return err
	}
	if err := fetchPython(work + "/python"); err != nil {
		return err
	}
	environment := work + "/environment"
	if err := run(nil, work+"/python/bin/python3", "-m", "venv", environment); err != nil {
		return err
	}
	if err := run(nil, environment+"/bin/pip", "install", "--quiet", "--disable-pip-version-check", "pydantic"); err != nil {
		return err
	}
	if err := run([]string{"PATH=" + environment + "/bin:" + os.Getenv("PATH")}, "go", "test", "-run", "^TestSpamBayes$", "-v", "-spambayes", work+"/spambayes/spambayes", "."); err != nil {
		return err
	}
	// Each pair holds pydantic's name for a refusal and an input that the script must refuse with it:
	// a key outside of the inputs, a string in a number's place, and a number that is not finite.
	for _, refused := range [][2]string{
		{"extra_forbidden", `{"tails": [], "counts": [], "tables": [], "more": []}`},
		{"float_type", `{"tails": [["0.5", 2]], "counts": [], "tables": []}`},
		{"finite_number", `{"tails": [[NaN, 2]], "counts": [], "tables": []}`},
	} {
		refusal, input := refused[0], refused[1]
		var message bytes.Buffer
		command := exec.Command(environment+"/bin/python3", "-I", "client-tests/spambayes.py", work+"/spambayes/spambayes")
		command.Stdin, command.Stderr = strings.NewReader(input+"\n"), &message
		if err := command.Run(); err == nil || !strings.Contains(message.String(), "type="+refusal+",") {
			os.Stderr.Write(message.Bytes())
			return fmt.Errorf("client-tests/spambayes.py must refuse %s with %s", input, refusal)
		}
	}
	return nil
}

func spamCorpus(work string) error {
	for _, name := range []string{"spamassassin", "enron", "enron-archive"} {
		if err := os.Mkdir(work+"/"+name, 0o755); err != nil {
			return err
		}
	}
	extract := func(url, compression, directory string) error {
		reader, writer := io.Pipe()
		command := exec.Command("tar", "--extract", compression, "--no-same-owner", "--directory", directory)
		command.Stdin, command.Stdout, command.Stderr = reader, os.Stdout, os.Stderr
		if err := command.Start(); err != nil {
			return err
		}
		downloaded := make(chan error, 1)
		go func() {
			err := download(url, writer)
			writer.CloseWithError(err)
			downloaded <- err
		}()
		err := command.Wait()
		reader.Close()
		if failed := <-downloaded; failed != nil {
			return failed
		}
		return err
	}
	for _, archive := range []string{"20030228_easy_ham", "20030228_easy_ham_2", "20030228_hard_ham", "20030228_spam", "20050311_spam_2"} {
		if err := extract("https://spamassassin.apache.org/old/publiccorpus/"+archive+".tar.bz2", "--bzip2", work+"/spamassassin"); err != nil {
			return err
		}
	}
	// Each archive holds a file of shell commands beside its messages.
	commands, err := filepath.Glob(work + "/spamassassin/*/cmds")
	if err != nil {
		return err
	}
	if len(commands) == 0 {
		return fmt.Errorf("the SpamAssassin archives hold no cmds file")
	}
	for _, name := range commands {
		if err := os.Remove(name); err != nil {
			return err
		}
	}
	if err := extract("https://www2.aueb.gr/users/ion/data/enron-spam/preprocessed/enron1.tar.gz", "--gzip", work+"/enron-archive"); err != nil {
		return err
	}
	for _, name := range []string{"ham", "spam"} {
		if err := os.Rename(work+"/enron-archive/enron1/"+name, work+"/enron/"+name); err != nil {
			return err
		}
	}
	// An Enron-Spam file is a Subject line and a body, so an empty line after the first line makes it a message.
	messages, err := filepath.Glob(work + "/enron/*/*")
	if err != nil {
		return err
	}
	for _, name := range messages {
		content, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if subject, body, found := bytes.Cut(content, []byte("\n")); found {
			content = append(append(append([]byte{}, subject...), '\n', '\n'), body...)
		}
		if err := os.WriteFile(name, content, 0o644); err != nil {
			return err
		}
	}
	for _, corpus := range []string{"spamassassin", "enron"} {
		if err := run(nil, "go", "test", "-run", "^TestSpamCorpus$", "-v", "-spam-corpus", work+"/"+corpus, "."); err != nil {
			return err
		}
	}
	return nil
}
