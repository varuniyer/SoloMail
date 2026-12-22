package main

import (
	"cmp"
	"math"
	"slices"
)

// docs/spam-filter.md names the source of the two constants of a token's probability.
const (
	assumedProbability = 0.5
	strength           = 0.45
)

// tokenProbability returns the probability of docs/spam-filter.md for a token with the counts
// of spam and of ham among the totals.
func tokenProbability(spam, ham, spamTotal, hamTotal uint64) float64 {
	spamRatio, hamRatio := float64(spam)/float64(max(spamTotal, 1)), float64(ham)/float64(max(hamTotal, 1))
	if spamRatio+hamRatio == 0 {
		return assumedProbability
	}
	messages := float64(spam+ham) / messageUnits
	// Each conversion rounds its product, so the compiler keeps each product separate from the sum on arm64.
	return (float64(strength*assumedProbability) + float64(messages*(spamRatio/(spamRatio+hamRatio)))) / (strength + messages)
}

// chiSquareTail returns the probability that a chi-square variable with an even number of degrees
// of freedom is at least chiSquare. An exponential that underflows is a tail below the smallest float64.
func chiSquareTail(chiSquare float64, degreesOfFreedom int) float64 {
	half := chiSquare / 2
	term := math.Exp(-half)
	if term == 0 {
		return 0
	}
	sum := term
	for index := 1; index < degreesOfFreedom/2; index++ {
		term *= half / float64(index)
		sum += term
	}
	return min(sum, 1)
}

// spamScore returns the score of a message whose tokens have the probabilities, between zero
// for ham and one for spam. docs/spam-filter.md holds the formula.
func spamScore(probabilities []float64) float64 {
	distance := func(probability float64) float64 { return math.Abs(probability - 0.5) }
	significant := slices.DeleteFunc(slices.Clone(probabilities), func(probability float64) bool { return distance(probability) < 0.1 })
	// Of two probabilities at one distance, the one below one half comes first, so a cut between them keeps the ham's.
	slices.SortFunc(significant, func(first, second float64) int {
		return cmp.Or(cmp.Compare(distance(second), distance(first)), cmp.Compare(first, second))
	})
	significant = significant[:min(len(significant), 150)]
	chiSquare, complementChiSquare := 0.0, 0.0
	for _, probability := range significant {
		chiSquare -= 2 * math.Log(probability)
		complementChiSquare -= 2 * math.Log(1-probability)
	}
	degreesOfFreedom := 2 * len(significant)
	return (1 + chiSquareTail(chiSquare, degreesOfFreedom) - chiSquareTail(complementChiSquare, degreesOfFreedom)) / 2
}
