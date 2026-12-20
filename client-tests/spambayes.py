"""Prints what SpamBayes, whose spambayes package the first argument's directory holds, computes
for the inputs of TestSpamBayes. Standard input holds the inputs as JSON, and standard output gets
SpamBayes's options and results as JSON."""

import sys
from collections.abc import Mapping
from typing import ClassVar

from pydantic import BaseModel, ConfigDict

sys.path.insert(0, sys.argv[1])
from spambayes.chi2 import chi2Q
from spambayes.classifier import Classifier
from spambayes.Options import options


class FrozenFiniteModel(BaseModel):
    """Keeps the values that a validation gave it and refuses a number that is not finite."""

    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, allow_inf_nan=False)


class Table(FrozenFiniteModel):
    """Holds the counts of messages, each token's two counts, and each message's tokens."""

    spam: int
    ham: int
    tokens: dict[str, tuple[int, int]]
    messages: list[list[str]]


class Inputs(FrozenFiniteModel):
    """Holds the inputs of TestSpamBayes. Go writes a whole chi-square without a fraction, and
    strict mode reads a JSON integer as a float where the field is one."""

    tails: list[tuple[float, int]]
    counts: list[tuple[int, int, int, int]]
    tables: list[Table]


class Results(FrozenFiniteModel):
    """Holds SpamBayes's options and what it computes for each of the inputs."""

    options: list[int | float]
    tails: list[float]
    probabilities: list[float]
    scores: list[list[float]]


def classifier(spam: int, ham: int, tokens: Mapping[str, tuple[int, int]]) -> Classifier:
    """Returns a classifier that holds the counts of messages and each token's counts."""
    trained = Classifier()
    trained.nspam, trained.nham = spam, ham
    for token, (spam_count, ham_count) in tokens.items():
        record = trained.WordInfoClass()
        record.spamcount, record.hamcount = spam_count, ham_count
        trained.wordinfo[token] = record
    return trained


# Strict mode refuses a value whose type is another than its field's, and extra="forbid" refuses a
# key that names no field, in every model that a validation reaches.
inputs = Inputs.model_validate_json(sys.stdin.buffer.read(), strict=True, extra="forbid")
probabilities: list[float] = []
for spam_count, ham_count, spam, ham in inputs.counts:
    trained = classifier(spam, ham, {"token": (spam_count, ham_count)})
    probabilities.append(trained.probability(trained.wordinfo["token"]))
scores: list[list[float]] = []
for table in inputs.tables:
    trained = classifier(table.spam, table.ham, table.tokens)
    scores.append([trained.chi2_spamprob(message) for message in table.messages])
_ = sys.stdout.write(
    Results.model_validate(
        {
            "options": [
                options["Classifier", "unknown_word_prob"],
                options["Classifier", "unknown_word_strength"],
                options["Classifier", "minimum_prob_strength"],
                options["Classifier", "max_discriminators"],
                options["Categorization", "spam_cutoff"],
                options["Categorization", "ham_cutoff"],
            ],
            "tails": [chi2Q(chi_square, degrees) for chi_square, degrees in inputs.tails],
            "probabilities": probabilities,
            "scores": scores,
        },
        strict=True,
        extra="forbid",
    ).model_dump_json(warnings="error")
)
