"""Prints what SpamBayes, whose spambayes package the first argument's directory holds, computes
for the inputs of TestSpamBayes. Standard input holds the inputs as JSON, and standard output gets
SpamBayes's options and results as JSON."""

import json
import sys

sys.path.insert(0, sys.argv[1])
from spambayes.chi2 import chi2Q
from spambayes.classifier import Classifier
from spambayes.Options import options


def classifier(spam, ham, tokens):
    """Returns a classifier that holds the counts of messages and each token's counts."""
    trained = Classifier()
    trained.nspam, trained.nham = spam, ham
    for token, (spam_count, ham_count) in tokens.items():
        record = trained.WordInfoClass()
        record.spamcount, record.hamcount = spam_count, ham_count
        trained.wordinfo[token] = record
    return trained


inputs = json.load(sys.stdin)
probabilities = []
for spam_count, ham_count, spam, ham in inputs["counts"]:
    trained = classifier(spam, ham, {"token": (spam_count, ham_count)})
    probabilities.append(trained.probability(trained.wordinfo["token"]))
scores = []
for table in inputs["tables"]:
    trained = classifier(table["spam"], table["ham"], table["tokens"])
    scores.append([trained.chi2_spamprob(message) for message in table["messages"]])
json.dump(
    {
        "options": [
            options["Classifier", "unknown_word_prob"],
            options["Classifier", "unknown_word_strength"],
            options["Classifier", "minimum_prob_strength"],
            options["Classifier", "max_discriminators"],
            options["Categorization", "spam_cutoff"],
            options["Categorization", "ham_cutoff"],
        ],
        "tails": [chi2Q(chi_square, degrees) for chi_square, degrees in inputs["tails"]],
        "probabilities": probabilities,
        "scores": scores,
    },
    sys.stdout,
)
