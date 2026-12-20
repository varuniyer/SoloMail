"""Prints what SpamBayes, whose spambayes package the first argument's directory holds, computes
for the inputs of TestSpamBayes. Standard input holds the inputs as JSON, and standard output gets
SpamBayes's options and results as JSON."""

import json
import sys
from collections.abc import Mapping

sys.path.insert(0, sys.argv[1])
from spambayes.chi2 import chi2Q
from spambayes.classifier import Classifier
from spambayes.Options import options


def classifier(spam: int, ham: int, tokens: Mapping[str, object]) -> Classifier:
    """Returns a classifier that holds the counts of messages and each token's counts."""
    trained = Classifier()
    trained.nspam, trained.nham = spam, ham
    for token, counts in tokens.items():
        match counts:
            case [int() as spam_count, int() as ham_count]:
                record = trained.WordInfoClass()
                record.spamcount, record.hamcount = spam_count, ham_count
                trained.wordinfo[token] = record
            case _:
                raise TypeError(f"{counts!r} is not a token's two counts.")
    return trained


match json.load(sys.stdin):
    case {"tails": list() as tails, "counts": list() as counts, "tables": list() as tables}:
        pass
    case inputs:
        raise TypeError(f"{inputs!r} is not an object of tails, counts, and tables.")
tail_probabilities: list[float] = []
for tail in tails:
    match tail:
        case [int() | float() as chi_square, int() as degrees]:
            tail_probabilities.append(chi2Q(chi_square, degrees))
        case _:
            raise TypeError(f"{tail!r} is not a chi-square value and its degrees of freedom.")
probabilities: list[float] = []
for count in counts:
    match count:
        case [int() as spam_count, int() as ham_count, int() as spam, int() as ham]:
            trained = classifier(spam, ham, {"token": (spam_count, ham_count)})
            probabilities.append(trained.probability(trained.wordinfo["token"]))
        case _:
            raise TypeError(
                f"{count!r} is not a token's two counts and the two counts of messages."
            )
scores: list[list[float]] = []
for table in tables:
    match table:
        case {
            "spam": int() as spam,
            "ham": int() as ham,
            "tokens": dict() as tokens,
            "messages": list() as messages,
        }:
            trained = classifier(spam, ham, tokens)
            table_scores: list[float] = []
            for message in messages:
                if not isinstance(message, list):
                    raise TypeError(f"{message!r} is not a message's tokens.")
                words: list[str] = []
                for word in message:
                    if not isinstance(word, str):
                        raise TypeError(f"{word!r} is not a token.")
                    words.append(word)
                table_scores.append(trained.chi2_spamprob(words))
            scores.append(table_scores)
        case _:
            raise TypeError(f"{table!r} is not a table of counts with its messages.")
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
        "tails": tail_probabilities,
        "probabilities": probabilities,
        "scores": scores,
    },
    sys.stdout,
)
