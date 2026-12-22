package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"slices"
	"sync"
	"time"
)

// spamFilterName is the file of the data directory that holds the filter's state, and
// spamFilterField is the header field that carries the filter's verdict on a delivery.
const (
	spamFilterName  = ".spam-filter.json"
	spamFilterField = "Solomail-Spam-Filter"
)

// docs/spam-filter.md names the verdict on each side of the two cutoffs and their source.
const (
	spamCutoff = 0.90
	hamCutoff  = 0.20
)

// messageUnits is the number of units that a count holds for one message, and trainingUnits
// holds the units of a training as each of its keys, which docs/spam-filter.md states.
const messageUnits = 2

var trainingUnits = map[string]uint64{"spam": messageUnits, "ham": messageUnits, "read": messageUnits / 2}

// minimumTrained is the number of spam messages and of ham messages that the filter needs before it gives a score.
const minimumTrained = 100

// A tokenCounts holds the units of spam and of ham that held a token, and the number of the
// training that last changed them.
type tokenCounts struct {
	Spam, Ham, Training uint64
}

// A trainedMessage holds what a message is trained as, "spam", "ham", or "read", and the
// number of its training.
type trainedMessage struct {
	As       string
	Training uint64
}

// A spamFilterState holds the units of spam and of ham that the filter is trained on, the number
// of trainings so far, the counts of each token, and each trained message under the SHA-256 of
// its first tokenizedBytes in hexadecimal.
type spamFilterState struct {
	Spam, Ham, Trainings uint64
	Tokens               map[string]tokenCounts
	Messages             map[string]trainedMessage
}

// A spamFilter scores each delivery and learns from the messages that a caller names. minimum is the units of spam
// and of ham that a score needs, and tokenLimit and messageLimit are the numbers of tokens and of trained messages that
// the state holds. stateMutex guards the state, and saving orders the writes of the file, which happen outside of stateMutex.
type spamFilter struct {
	path, hostname           string
	minimum                  uint64
	tokenLimit, messageLimit int
	stateMutex, saving       sync.Mutex
	state                    spamFilterState
}

// readSpamFilterState reads a state file's content and refuses one outside of the format.
func readSpamFilterState(content []byte) (spamFilterState, error) {
	state := spamFilterState{Tokens: map[string]tokenCounts{}, Messages: map[string]trainedMessage{}}
	if err := json.Unmarshal(content, &state); err != nil {
		return state, err
	}
	for _, trained := range state.Messages {
		if trainingUnits[trained.As] == 0 {
			return state, fmt.Errorf("the state names a message that is trained as %q", trained.As)
		}
	}
	if state.Tokens == nil || state.Messages == nil {
		return state, errors.New("the state lacks its tokens or its messages")
	}
	return state, nil
}

// openSpamFilter reads the state file, and a missing file is an untrained filter. It sets a file
// that it fails to read aside under a name with the time, so the next save leaves that file's content alone.
func openSpamFilter(path, hostname string) *spamFilter {
	opened := &spamFilter{path: path, hostname: hostname, minimum: minimumTrained * messageUnits, tokenLimit: 100_000, messageLimit: 50_000}
	content, err := os.ReadFile(path)
	if err == nil {
		opened.state, err = readSpamFilterState(content)
	}
	if err != nil {
		opened.state, _ = readSpamFilterState([]byte("{}"))
		if !errors.Is(err, fs.ErrNotExist) {
			aside := path + ".set-aside-" + time.Now().UTC().Format("20060102T150405.000000000Z")
			log.Printf("The spam filter starts untrained, because its state is unreadable: %v. The file's new name is %s: %v", err, aside, os.Rename(path, aside))
		}
	}
	return opened
}

// score returns the spam score of a message with the tokens, and false while the filter is
// trained on fewer than minimumTrained messages of spam or of ham.
func (f *spamFilter) score(tokens []string) (float64, bool) {
	f.stateMutex.Lock()
	defer f.stateMutex.Unlock()
	if min(f.state.Spam, f.state.Ham) < f.minimum {
		return 0, false
	}
	var probabilities []float64
	for _, token := range tokens {
		if counts, found := f.state.Tokens[token]; found {
			probabilities = append(probabilities, tokenProbability(counts.Spam, counts.Ham, f.state.Spam, f.state.Ham))
		}
	}
	return spamScore(probabilities), true
}

// count adds the units of a training as "spam", "ham", or "read" to the totals and to each
// token's counts, or takes them away, while the caller holds stateMutex. A token leaves the state
// when its counts reach zero.
func (f *spamFilter) count(tokens []string, as string, add bool) {
	units := trainingUnits[as]
	changed := func(held uint64) uint64 {
		if add {
			return held + units
		}
		// An eviction may have taken the token's earlier counts, so the token may hold less than the training added.
		return held - min(held, units)
	}
	if as == "spam" {
		f.state.Spam = changed(f.state.Spam)
	} else {
		f.state.Ham = changed(f.state.Ham)
	}
	for _, token := range tokens {
		counts := f.state.Tokens[token]
		if as == "spam" {
			counts.Spam = changed(counts.Spam)
		} else {
			counts.Ham = changed(counts.Ham)
		}
		counts.Training = f.state.Trainings
		if counts.Spam+counts.Ham == 0 {
			delete(f.state.Tokens, token)
		} else {
			f.state.Tokens[token] = counts
		}
	}
}

// train trains the filter on the message in each file as what stands beside the file's path, and
// saves the state where a training changed it. "spam" and "ham" replace every earlier training
// of a message, and "read" trains only a message without one.
func (f *spamFilter) train(trainedAs map[string]string) {
	if f == nil {
		return
	}
	changed := false
	// A training numbers each message in the order of its path, so that the eviction's tie between tokens
	// of equal counts falls the same way in every run.
	for _, path := range slices.Sorted(maps.Keys(trainedAs)) {
		as := trainedAs[path]
		// A message that another session has removed stays as it is trained.
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(file, tokenizedBytes))
		file.Close()
		if err != nil {
			continue
		}
		tokens := tokenize(content, f.hostname)
		key := fmt.Sprintf("%x", sha256.Sum256(content))
		f.stateMutex.Lock()
		if earlier := f.state.Messages[key].As; earlier != as && (as != "read" || earlier == "") {
			f.state.Trainings++
			if earlier != "" {
				f.count(tokens, earlier, false)
			}
			f.count(tokens, as, true)
			f.state.Messages[key] = trainedMessage{as, f.state.Trainings}
			changed = true
		}
		f.stateMutex.Unlock()
	}
	if !changed {
		return
	}
	f.saving.Lock()
	defer f.saving.Unlock()
	f.stateMutex.Lock()
	// docs/spam-filter.md states what an eviction leaves.
	if len(f.state.Tokens) > f.tokenLimit {
		tokens := slices.SortedFunc(maps.Keys(f.state.Tokens), func(first, second string) int {
			firstCounts, secondCounts := f.state.Tokens[first], f.state.Tokens[second]
			return cmp.Or(cmp.Compare(firstCounts.Spam+firstCounts.Ham, secondCounts.Spam+secondCounts.Ham), cmp.Compare(firstCounts.Training, secondCounts.Training), cmp.Compare(first, second))
		})
		for _, token := range tokens[:len(tokens)-f.tokenLimit*9/10] {
			delete(f.state.Tokens, token)
		}
	}
	if len(f.state.Messages) > f.messageLimit {
		keys := slices.SortedFunc(maps.Keys(f.state.Messages), func(first, second string) int {
			return cmp.Compare(f.state.Messages[first].Training, f.state.Messages[second].Training)
		})
		for _, key := range keys[:len(keys)-f.messageLimit*9/10] {
			delete(f.state.Messages, key)
		}
	}
	content, err := json.Marshal(f.state)
	f.stateMutex.Unlock()
	if err == nil {
		err = saveJSON(f.path, json.RawMessage(content))
	}
	if err != nil {
		log.Print(err)
	}
}
