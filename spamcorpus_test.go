package main

import (
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var spamCorpus = flag.String("spam-corpus", "", "directory whose subdirectories hold one message per file, spam where the subdirectory's name holds \"spam\" and ham elsewhere")

// TestSpamCorpus measures the filter on the corpus of -spam-corpus, which go run ./client-tests spam-corpus
// fetches. It logs the verdicts and the scores of a ten-fold cross-validation for each
// subdirectory, and the verdicts of filters that few messages trained.
func TestSpamCorpus(t *testing.T) {
	if *spamCorpus == "" {
		t.Skip("-spam-corpus names no directory")
	}
	type corpusMessage struct {
		path, subdirectory string
		tokens             []string
	}
	trainedAs := func(held corpusMessage) string {
		if strings.Contains(held.subdirectory, "spam") {
			return "spam"
		}
		return "ham"
	}
	subdirectories, err := os.ReadDir(*spamCorpus)
	if err != nil {
		t.Fatal(err)
	}
	var messages []corpusMessage
	for _, subdirectory := range subdirectories {
		files, err := os.ReadDir(filepath.Join(*spamCorpus, subdirectory.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			path := filepath.Join(*spamCorpus, subdirectory.Name(), file.Name())
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			messages = append(messages, corpusMessage{path, subdirectory.Name(), tokenize(content, serverName)})
		}
	}
	// A fixed seed gives each run the same order, and a message's place in the order decides its fold.
	order := rand.New(rand.NewPCG(1, 2))
	order.Shuffle(len(messages), func(first, second int) { messages[first], messages[second] = messages[second], messages[first] })

	// Each fold's filter learns from the files of the other folds as it learns from a mailbox's
	// files, 200 with each save, under its limits of tokens and of trained messages.
	const folds = 10
	type verdicts struct {
		spam, unsure, ham int
		scoresByTenth     [10]int
	}
	bySubdirectory := map[string]*verdicts{}
	for fold := range folds {
		filter := openSpamFilter(filepath.Join(t.TempDir(), spamFilterName), serverName)
		byPath := map[string]string{}
		for index, held := range messages {
			if index%folds != fold {
				byPath[held.path] = trainedAs(held)
			}
			if len(byPath) == 200 || index == len(messages)-1 {
				filter.train(byPath)
				clear(byPath)
			}
		}
		for index, held := range messages {
			if index%folds != fold {
				continue
			}
			score, trained := filter.score(held.tokens)
			if !trained {
				t.Fatalf("the corpus trains the filter on %d units of spam and %d of ham, below its minimum", filter.state.Spam, filter.state.Ham)
			}
			if bySubdirectory[held.subdirectory] == nil {
				bySubdirectory[held.subdirectory] = &verdicts{}
			}
			counted := bySubdirectory[held.subdirectory]
			counted.scoresByTenth[min(int(score*10), 9)]++
			switch {
			case score >= spamCutoff:
				counted.spam++
			case score <= hamCutoff:
				counted.ham++
			default:
				counted.unsure++
			}
		}
		if fold == 0 {
			t.Logf("the first fold's filter holds %d tokens of %d trained messages", len(filter.state.Tokens), len(filter.state.Messages))
		}
	}
	for _, subdirectory := range subdirectories {
		counted := bySubdirectory[subdirectory.Name()]
		t.Logf("%s: %d spam, %d unsure, %d ham, and by tenth of the score %v", subdirectory.Name(), counted.spam, counted.unsure, counted.ham, counted.scoresByTenth)
	}

	// Five filters of each size learn from the first messages of a new order and score the others.
	// A minimum of zero lets a filter of the smaller sizes give a score.
	for _, size := range []int{10, 20, 50, 100, 200, 500} {
		hamAsSpam, ham, spamAsSpam, spam := 0, 0, 0, 0
		for range 5 {
			filter := openSpamFilter(filepath.Join(t.TempDir(), spamFilterName), serverName)
			filter.minimum = 0
			trained := map[string]int{}
			var others []corpusMessage
			for _, index := range order.Perm(len(messages)) {
				if held := messages[index]; trained[trainedAs(held)] < size {
					trained[trainedAs(held)]++
					filter.count(held.tokens, trainedAs(held), true)
				} else {
					others = append(others, held)
				}
			}
			for _, held := range others {
				score, _ := filter.score(held.tokens)
				switch {
				case trainedAs(held) == "spam" && score >= spamCutoff:
					spam, spamAsSpam = spam+1, spamAsSpam+1
				case trainedAs(held) == "spam":
					spam++
				case score >= spamCutoff:
					ham, hamAsSpam = ham+1, hamAsSpam+1
				default:
					ham++
				}
			}
		}
		t.Logf("after %d messages of spam and of ham each: %d of %d ham and %d of %d spam get the verdict spam", size, hamAsSpam, ham, spamAsSpam, spam)
	}
}
