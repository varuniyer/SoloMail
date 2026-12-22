package main

import (
	"math"
	"slices"
	"testing"
)

// near tells whether the value is the expected one to six digits, which is the precision of the
// numerical integration that computed the expected chi-square tails.
func near(value, expected float64) bool {
	return math.Abs(value-expected) <= 1e-6*max(expected, 1e-30)
}

// The expected values are Robinson's formula in exact fractions with the strength 0.45 and the
// assumed probability 0.5. The counts are in units, two for each message.
func TestTokenProbabilityIsRobinsons(t *testing.T) {
	for _, test := range []struct {
		spam, ham, spamTotal, hamTotal uint64
		expected                       float64
	}{
		{6, 2, 20, 40, 0.8210272873194222},
		{2, 0, 10, 14, 0.8448275862068966},
		{0, 8, 100, 80, 0.05056179775280899},
		{50, 50, 200, 200, 0.5},
		{4, 6, 400, 60, 0.12468723936613844},
		// A message that the user only read counts half: one ham in full and two that were read, of 20 messages of each class.
		{0, 4, 40, 40, 0.09183673469387754},
		{0, 0, 40, 40, 0.5},
	} {
		if probability := tokenProbability(test.spam, test.ham, test.spamTotal, test.hamTotal); !near(probability, test.expected) {
			t.Errorf("tokenProbability(%d, %d, %d, %d) = %v in place of %v", test.spam, test.ham, test.spamTotal, test.hamTotal, probability, test.expected)
		}
	}
}

// The first seven expected values are the levels of the critical values in a chi-square table, and
// the others come from a numerical integration of the chi-square density.
func TestChiSquareTailAgreesWithTheTableAndTheDensity(t *testing.T) {
	for _, test := range []struct {
		chiSquare        float64
		degreesOfFreedom int
		expected         float64
	}{
		{5.991, 2, 0.0500116150265723},
		{9.488, 4, 0.04999440557798803},
		{18.307, 10, 0.05000058909139075},
		{23.209, 10, 0.010000865814738852},
		{31.410, 20, 0.05000523920230756},
		{3.940, 10, 0.950013090789961},
		{124.342, 100, 0.050000715769965294},
		{300, 300, 0.4891417702506185},
		{80, 300, 0.9999999999999686},
		{600, 300, 3.290836613616916e-22},
		{1, 2, 0.6065306597125318},
		{40, 2, 2.061153622438155e-09},
		{0, 300, 1},
		{0, 0, 1},
		{1e6, 300, 0},
		{math.Inf(1), 300, 0},
	} {
		if tail := chiSquareTail(test.chiSquare, test.degreesOfFreedom); !near(tail, test.expected) || tail > 1 {
			t.Errorf("chiSquareTail(%v, %d) = %v in place of %v", test.chiSquare, test.degreesOfFreedom, tail, test.expected)
		}
	}
}

// The expected scores come from the numerical integration as well.
func TestSpamScoreCombinesTheSignificantProbabilities(t *testing.T) {
	for _, test := range []struct {
		probabilities []float64
		expected      float64
	}{
		{[]float64{0.9, 0.8, 0.95}, 0.9806736213008233},
		{[]float64{0.1, 0.2, 0.3}, 0.07378974146685796},
		{[]float64{0.9, 0.1}, 0.5},
		{[]float64{0.99, 0.45, 0.55, 0.2, 0.7, 0.61}, 0.8403676504591602},
		{slices.Concat(slices.Repeat([]float64{0.845}, 10), slices.Repeat([]float64{0.155}, 4)), 0.9159015641358828},
		// Probabilities within a tenth of one half count as little as an empty list.
		{[]float64{0.55, 0.45, 0.41, 0.59}, 0.5},
		{nil, 0.5},
		// Of 151 probabilities the 150 farthest from one half count, so the 0.61 leaves the score as it is.
		{append(slices.Repeat([]float64{0.99}, 150), 0.61), 1},
		{append(slices.Repeat([]float64{0.01}, 150), 0.61), 0},
		// At one distance from one half, the cut keeps the probabilities of ham.
		{slices.Concat(slices.Repeat([]float64{0.9}, 150), slices.Repeat([]float64{0.1}, 150)), 0},
	} {
		if score := spamScore(test.probabilities); math.Abs(score-test.expected) > 1e-6 {
			t.Errorf("spamScore(%v) = %v in place of %v", test.probabilities, score, test.expected)
		}
	}
}
