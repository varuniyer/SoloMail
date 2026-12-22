package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

var spamBayes = flag.String("spambayes", "", "directory that holds SpamBayes's spambayes package, which client-tests/spambayes.sh fetches")

// TestSpamBayes gives generated inputs to the filter's score and to SpamBayes's own code, which
// client-tests/spambayes.py runs, and requires the same chi-square probabilities, token
// probabilities, and scores. A count of SpamBayes's is messageUnits of the filter's.
func TestSpamBayes(t *testing.T) {
	if *spamBayes == "" {
		t.Skip("-spambayes names no directory")
	}
	// tied marks a table whose one message has a tie at the cut of the tokens that count.
	type countTable struct {
		Spam     uint64               `json:"spam"`
		Ham      uint64               `json:"ham"`
		Tokens   map[string][2]uint64 `json:"tokens"`
		Messages [][]string           `json:"messages"`
		tied     bool
	}
	var inputs struct {
		Tails  [][2]float64 `json:"tails"`
		Counts [][4]uint64  `json:"counts"`
		Tables []countTable `json:"tables"`
	}
	randomSource := rand.New(rand.NewPCG(3, 4))

	// The chi-squares reach from zero past the 1,490 at which the exponential underflows, and the
	// degreesOfFreedom are each even number up to the 300 of 150 tokens.
	for degreesOfFreedom := 2.0; degreesOfFreedom <= 300; degreesOfFreedom += 2 {
		for _, chiSquare := range []float64{0, 1e-9, 0.5, degreesOfFreedom / 2, degreesOfFreedom, 2 * degreesOfFreedom, 700, 1400, 1500, 3000, randomSource.Float64() * 2 * degreesOfFreedom} {
			inputs.Tails = append(inputs.Tails, [2]float64{chiSquare, degreesOfFreedom})
		}
	}

	// The counts hold each token of at most three messages among at most three of spam and of ham,
	// which covers a token of one kind of message alone, and 2,000 generated tokens.
	for spam := range uint64(4) {
		for ham := range uint64(4) {
			for spamCount := range spam + 1 {
				for hamCount := range ham + 1 {
					if spamCount+hamCount > 0 {
						inputs.Counts = append(inputs.Counts, [4]uint64{spamCount, hamCount, spam, ham})
					}
				}
			}
		}
	}
	for range 2000 {
		spam, ham := 1+randomSource.Uint64N(100_000), 1+randomSource.Uint64N(100_000)
		inputs.Counts = append(inputs.Counts, [4]uint64{randomSource.Uint64N(spam + 1), 1 + randomSource.Uint64N(ham), spam, ham})
	}

	// Each table gives 2,000 tokens generated counts. A token of spam alone and one of ham alone
	// stand at one distance where their counts are equal, so a table holds tokens of one of the
	// two alone. A message holds up to 1,000 of the tokens and a token outside of the table.
	for number := range uint64(24) {
		table := countTable{Spam: 1 + randomSource.Uint64N(3000), Ham: 1 + randomSource.Uint64N(3000), Tokens: map[string][2]uint64{}}
		for token := range 2000 {
			// A token of few messages is common, and the fourth power makes a small count likely.
			table.Tokens[fmt.Sprint("token", token)] = [2]uint64{
				max(uint64(math.Pow(randomSource.Float64(), 4)*float64(table.Spam+1)), number%2),
				max(uint64(math.Pow(randomSource.Float64(), 4)*float64(table.Ham+1)), 1-number%2),
			}
		}
		for _, size := range []int{0, 1, 2, 10, 50, 149, 150, 151, 152, 200, 300, 400, 600, 800, 1000} {
			message := []string{"unknown"}
			for _, token := range randomSource.Perm(2000)[:size] {
				message = append(message, fmt.Sprint("token", token))
			}
			table.Messages = append(table.Messages, message)
		}
		inputs.Tables = append(inputs.Tables, table)
	}
	// In each of these tables, 80 tokens have the counts and 80 have them exchanged. All 160 stand
	// at one distance from one half, 80 on each side, in one message. The first table's tokens are
	// each in two messages, of spam alone or of ham alone, among unequal totals.
	for index, counts := range [][2]uint64{{2, 0}, {2, 1}, {40, 13}} {
		table := countTable{Spam: 1000, Ham: 1000 - 300*uint64(1-min(index, 1)), Tokens: map[string][2]uint64{}, Messages: [][]string{nil}, tied: true}
		for token := range 80 {
			table.Tokens[fmt.Sprint("spam", token)], table.Tokens[fmt.Sprint("ham", token)] = counts, [2]uint64{counts[1], counts[0]}
			table.Messages[0] = append(table.Messages[0], fmt.Sprint("spam", token), fmt.Sprint("ham", token))
		}
		inputs.Tables = append(inputs.Tables, table)
	}

	encoded, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	// -I keeps Python from the environment's variables and from the user's packages, and the new
	// directory holds no configuration for SpamBayes's options.
	script, err := filepath.Abs("client-tests/spambayes.py")
	if err != nil {
		t.Fatal(err)
	}
	python := exec.Command("python3", "-I", script, *spamBayes)
	python.Dir, python.Stdin = t.TempDir(), bytes.NewReader(encoded)
	var failure bytes.Buffer
	python.Stderr = &failure
	printed, err := python.Output()
	if err != nil {
		t.Fatalf("SpamBayes failed with %v: %s", err, failure.Bytes())
	}
	var results struct {
		Options       []float64   `json:"options"`
		Tails         []float64   `json:"tails"`
		Probabilities []float64   `json:"probabilities"`
		Scores        [][]float64 `json:"scores"`
	}
	if err := json.Unmarshal(printed, &results); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(results.Options, []float64{assumedProbability, strength, 0.1, 150, spamCutoff, hamCutoff}) {
		t.Errorf("SpamBayes's options are %v", results.Options)
	}
	// Go's exponential and the C library's differ in their last bit, which up to 150 terms of a sum carry.
	for index, tail := range inputs.Tails {
		if computed := chiSquareTail(tail[0], int(tail[1])); math.Abs(computed-results.Tails[index]) > 1e-14 {
			t.Errorf("the chi-square probability of %v is %v, and SpamBayes's is %v", tail, computed, results.Tails[index])
		}
	}
	// Both sides compute a probability with the same divisions, products, and sums, so the bits are equal.
	for index, counts := range inputs.Counts {
		if probability := tokenProbability(messageUnits*counts[0], messageUnits*counts[1], messageUnits*counts[2], messageUnits*counts[3]); probability != results.Probabilities[index] {
			t.Errorf("the probability of the counts %v is %v, and SpamBayes's is %v", counts, probability, results.Probabilities[index])
		}
	}
	for tableIndex, table := range inputs.Tables {
		filter := &spamFilter{state: spamFilterState{Spam: messageUnits * table.Spam, Ham: messageUnits * table.Ham, Tokens: map[string]tokenCounts{}}}
		for token, counts := range table.Tokens {
			filter.state.Tokens[token] = tokenCounts{Spam: messageUnits * counts[0], Ham: messageUnits * counts[1]}
		}
		for messageIndex, message := range table.Messages {
			score, _ := filter.score(message)
			difference := score - results.Scores[tableIndex][messageIndex]
			// At a tie, the filter keeps the tokens of ham and SpamBayes's sort keeps the tokens of spam, so the filter's score is
			// the lower one. Elsewhere the filter sums logarithms where SpamBayes takes the logarithm of a product, which differ in the last bits.
			if table.tied && difference > -1e-12 || !table.tied && math.Abs(difference) > 1e-12 {
				t.Errorf("table %d's message of %d tokens scores %v, and SpamBayes's score is %v", tableIndex, len(message), score, results.Scores[tableIndex][messageIndex])
			}
		}
	}
}
