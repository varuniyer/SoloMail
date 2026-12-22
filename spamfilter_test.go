package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// writeMessages writes each content to a file of a new directory and returns the files' paths.
func writeMessages(t *testing.T, contents ...string) []string {
	t.Helper()
	directory := t.TempDir()
	var paths []string
	for index, content := range contents {
		paths = append(paths, filepath.Join(directory, fmt.Sprint(index)))
		if err := os.WriteFile(paths[index], []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

// requireCounts fails the test unless the filter holds the units of spam and of ham, and the
// counts of spam and of ham for the token.
func requireCounts(t *testing.T, filter *spamFilter, spam, ham uint64, token string, tokenSpam, tokenHam uint64) {
	t.Helper()
	filter.stateMutex.Lock()
	defer filter.stateMutex.Unlock()
	if counts := filter.state.Tokens[token]; filter.state.Spam != spam || filter.state.Ham != ham || counts.Spam != tokenSpam || counts.Ham != tokenHam {
		t.Errorf("the filter holds %d units of spam and %d of ham, and %q counts %d and %d", filter.state.Spam, filter.state.Ham, token, counts.Spam, counts.Ham)
	}
}

func TestSpamFilterTrainsEachMessageAsOneClass(t *testing.T) {
	path := filepath.Join(t.TempDir(), spamFilterName)
	filter := openSpamFilter(path, serverName)
	messages := writeMessages(t, "Subject: first\r\n\r\nshared alpha\r\n", "Subject: second\r\n\r\nshared beta\r\n")
	// Each step trains the first message and names the counts after it.
	for _, step := range []struct {
		as                             string
		spam, ham, tokenSpam, tokenHam uint64
	}{
		{"read", 0, 1, 0, 1},
		{"read", 0, 1, 0, 1},
		{"spam", 2, 0, 2, 0},
		{"spam", 2, 0, 2, 0},
		{"read", 2, 0, 2, 0},
		{"ham", 0, 2, 0, 2},
		{"read", 0, 2, 0, 2},
		{"ham", 0, 2, 0, 2},
		{"spam", 2, 0, 2, 0},
	} {
		filter.train(map[string]string{messages[0]: step.as})
		requireCounts(t, filter, step.spam, step.ham, "body:alpha", step.tokenSpam, step.tokenHam)
	}
	filter.train(map[string]string{messages[1]: "ham", filepath.Join(t.TempDir(), "removed"): "spam"})
	requireCounts(t, filter, 2, 2, "body:shared", 2, 2)
	requireCounts(t, filter, 2, 2, "subject:second", 0, 2)

	// A new process reads the state that the last training saved, in a file of the mode 0600.
	if information, err := os.Stat(path); err != nil || information.Mode().Perm() != 0o600 {
		t.Errorf("the state file's mode = %v, %v", information.Mode(), err)
	}
	if reopened := openSpamFilter(path, serverName); !reflect.DeepEqual(reopened.state, filter.state) || len(reopened.state.Messages) != 2 {
		t.Errorf("a new process reads the state %+v in place of %+v", reopened.state, filter.state)
	}
	// A message's training holds after its file is gone, and an untraining removes each token whose counts reach zero.
	filter.train(map[string]string{messages[0]: "ham"})
	if err := os.Remove(messages[0]); err != nil {
		t.Fatal(err)
	}
	filter.train(map[string]string{messages[0]: "spam"})
	requireCounts(t, filter, 0, 4, "body:alpha", 0, 2)
	if _, held := filter.state.Tokens["subject:first"]; !held || len(filter.state.Tokens) != 5 {
		t.Errorf("the filter holds the tokens %v", filter.state.Tokens)
	}
}

func TestSpamFilterGivesItsFirstVerdictAtTheMinimumTraining(t *testing.T) {
	filter := openSpamFilter(filepath.Join(t.TempDir(), spamFilterName), serverName)
	spam, ham := []string{"body:pills", "body:shared"}, []string{"body:agenda", "body:shared"}
	for range minimumTrained - 1 {
		filter.count(spam, "spam", true)
		filter.count(ham, "ham", true)
	}
	filter.count(spam, "spam", true)
	// Two messages that the user read count as one message of ham.
	filter.count(ham, "read", true)
	if _, trained := filter.score(spam); trained {
		t.Error("the filter gives a verdict below its minimum of ham")
	}
	filter.count(ham, "read", true)
	ofSpam, trained := filter.score(spam)
	ofHam, _ := filter.score(append(ham, "body:unknown"))
	if unknownScore, _ := filter.score([]string{"body:unknown", "body:shared"}); !trained || ofSpam < 0.99 || ofHam > 0.01 || unknownScore != 0.5 {
		t.Errorf("the scores are %v for spam, %v for ham, and %v for unknown tokens, trained %v", ofSpam, ofHam, unknownScore, trained)
	}
}

func TestSpamFilterEvictsTheTokensOfTheFewestMessagesAndTheOldestTrainings(t *testing.T) {
	filter := openSpamFilter(filepath.Join(t.TempDir(), spamFilterName), serverName)
	filter.tokenLimit, filter.messageLimit = 10, 10
	// The words "twice" and "thrice" are in two and three messages, and each other word is in one.
	messages := writeMessages(t, "\r\noldest1 oldest2 twice thrice\r\n", "\r\nsecond1 second2 twice thrice\r\n", "\r\nread1 read2 read3 thrice\r\n", "\r\nnewest1 newest2 newest3\r\n")
	for index, as := range []string{"spam", "ham", "read"} {
		filter.train(map[string]string{messages[index]: as})
	}
	if len(filter.state.Tokens) != 9 {
		t.Fatalf("the filter holds the tokens %v below its limit", filter.state.Tokens)
	}
	// The twelfth token is past the limit of ten, and nine stay: the tokens that only a read message held leave first, then the oldest.
	filter.train(map[string]string{messages[3]: "spam"})
	held := slices.Sorted(maps.Keys(filter.state.Tokens))
	if expected := []string{"body:newest1", "body:newest2", "body:newest3", "body:oldest1", "body:oldest2", "body:second1", "body:second2", "body:thrice", "body:twice"}; !slices.Equal(held, expected) {
		t.Errorf("the filter holds %q after the eviction in place of %q", held, expected)
	}
	// The read message's tokens come back with its training as ham, which is the newest, and five of twelve tokens stay.
	filter.tokenLimit = 6
	filter.train(map[string]string{messages[2]: "ham"})
	held = slices.Sorted(maps.Keys(filter.state.Tokens))
	if expected := []string{"body:read1", "body:read2", "body:read3", "body:thrice", "body:twice"}; !slices.Equal(held, expected) {
		t.Errorf("the filter holds %q after the second eviction in place of %q", held, expected)
	}

	// The eleventh trained message is past the limit of ten, and the nine newest stay, so the first two train again.
	var more []string
	for number := range 7 {
		more = append(more, fmt.Sprintf("\r\nmessage%d\r\n", number))
	}
	spamBefore := filter.state.Spam
	for _, path := range append(writeMessages(t, more...), messages[0], messages[1]) {
		filter.train(map[string]string{path: "spam"})
	}
	if len(filter.state.Messages) != 9 || filter.state.Spam != spamBefore+2*9 {
		t.Errorf("the filter holds %d messages and %d units of spam after %d", len(filter.state.Messages), filter.state.Spam, spamBefore)
	}
}

func TestSpamFilterSetsAnUnreadableStateAside(t *testing.T) {
	for name, content := range map[string]string{"malformed JSON": `{"Spam": 2,`, "an empty file": "", "a negative count": `{"Spam":-2,"Tokens":{},"Messages":{}}`,
		"an unknown training": `{"Tokens":{},"Messages":{"key":{"As":"other","Training":1}}}`, "tokens without counts": `{"Tokens":null,"Messages":{}}`, "another type": `[1]`} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, spamFilterName)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			filter := openSpamFilter(path, serverName)
			if _, trained := filter.score([]string{"body:word"}); trained || len(filter.state.Tokens) != 0 {
				t.Errorf("the filter starts with the state %+v", filter.state)
			}
			filter.train(map[string]string{writeMessages(t, "\r\nword\r\n")[0]: "spam"})
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 2 || entries[0].Name() != spamFilterName || !strings.HasPrefix(entries[1].Name(), spamFilterName+".set-aside-") {
				t.Fatalf("the directory holds %v, %v", entries, err)
			}
			if aside, err := os.ReadFile(filepath.Join(directory, entries[1].Name())); err != nil || string(aside) != content {
				t.Errorf("the file that the filter set aside holds %q, %v", aside, err)
			}
			if reopened := openSpamFilter(path, serverName); reopened.state.Spam != 2 {
				t.Errorf("the state after the next training = %+v", reopened.state)
			}
		})
	}
	// A missing file is an untrained filter and leaves the directory as it is.
	directory := t.TempDir()
	openSpamFilter(filepath.Join(directory, spamFilterName), serverName)
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Errorf("the directory holds %v, %v", entries, err)
	}
}

// FuzzReadSpamFilterState requires of each state that the reader accepts a score between zero
// and one for its own tokens, and the same state after a save and a second read.
func FuzzReadSpamFilterState(fuzzer *testing.F) {
	fuzzer.Add([]byte(`{"Spam":200,"Ham":201,"Trainings":3,"Tokens":{"body:word":{"Spam":2,"Ham":1,"Training":3},"body:none":{}},"Messages":{"key":{"As":"read","Training":3}}}`))
	fuzzer.Add([]byte(`{"Spam":18446744073709551615,"Ham":200,"Tokens":{"a":{"Spam":18446744073709551615},"b":{"Ham":18446744073709551615,"Spam":1}},"Messages":{}}`))
	fuzzer.Add([]byte(`{"Spam":618,"Ham":200,"Tokens":{"0":{"Spam":1002209407300952170}}}`))
	fuzzer.Fuzz(func(t *testing.T, content []byte) {
		state, err := readSpamFilterState(content)
		if err != nil {
			return
		}
		path := filepath.Join(t.TempDir(), spamFilterName)
		filter := &spamFilter{path: path, state: state}
		var tokens []string
		for token := range state.Tokens {
			tokens = append(tokens, token)
		}
		if score, _ := filter.score(tokens); !(score >= 0 && score <= 1) {
			t.Errorf("the state %q scores its tokens as %v", content, score)
		}
		if err := saveJSON(path, state); err != nil {
			t.Fatal(err)
		}
		if reopened := openSpamFilter(path, serverName); !reflect.DeepEqual(reopened.state, state) {
			t.Errorf("the state %+v reads as %+v after a save", state, reopened.state)
		}
	})
}

// BenchmarkSpamFilterAtItsLimits measures a filter that holds its limits of tokens and of trained
// messages on a message of messageTokens words: its tokens, its score, and a training that
// changes the state and saves it. The training reports the state file's size.
func BenchmarkSpamFilterAtItsLimits(b *testing.B) {
	path := filepath.Join(b.TempDir(), spamFilterName)
	filter := openSpamFilter(path, serverName)
	filter.state.Spam, filter.state.Ham = uint64(2*filter.messageLimit), uint64(2*filter.messageLimit)
	for number := range uint64(filter.tokenLimit) {
		filter.state.Tokens[fmt.Sprintf("body:word%d", number)] = tokenCounts{2 + number%7, 2 + number%5, number}
	}
	for number := range uint64(filter.messageLimit) {
		filter.state.Messages[fmt.Sprintf("%064d", number)] = trainedMessage{"spam", number}
	}
	var text strings.Builder
	for number := range messageTokens {
		fmt.Fprintf(&text, "word%d ", number)
	}
	message := []byte("Content-Type: text/plain\r\n\r\n" + text.String())
	file := filepath.Join(b.TempDir(), "message")
	if err := os.WriteFile(file, message, 0o600); err != nil {
		b.Fatal(err)
	}
	tokens := tokenize(message, serverName)
	b.Run("tokenize", func(b *testing.B) {
		for range b.N {
			tokenize(message, serverName)
		}
	})
	b.Run("score", func(b *testing.B) {
		for range b.N {
			if _, trained := filter.score(tokens); !trained {
				b.Fatal("the filter gave no verdict")
			}
		}
	})
	b.Run("train", func(b *testing.B) {
		// Each second training replaces the one before it, so each one changes the state and writes the file.
		for turn := range b.N {
			filter.train(map[string]string{file: []string{"spam", "ham"}[turn%2]})
		}
		information, err := os.Stat(path)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(information.Size()), "state-bytes")
	})
}

// The paths are the digits 0 to 7 in a directory, so their order as text is their order as numbers.
func TestSpamFilterNumbersTheTrainingsOfOneCallInTheOrderOfTheirPaths(t *testing.T) {
	filter := openSpamFilter(filepath.Join(t.TempDir(), spamFilterName), serverName)
	var contents []string
	for index := range 8 {
		contents = append(contents, fmt.Sprintf("Subject: message %d\r\n\r\nword%d\r\n", index, index))
	}
	paths := writeMessages(t, contents...)
	trained := map[string]string{}
	for _, path := range paths {
		trained[path] = "spam"
	}
	filter.train(trained)
	filter.stateMutex.Lock()
	defer filter.stateMutex.Unlock()
	for index, content := range contents {
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
		if got, want := filter.state.Messages[key].Training, uint64(index+1); got != want {
			t.Errorf("message %d has training %d, want %d", index, got, want)
		}
	}
}
