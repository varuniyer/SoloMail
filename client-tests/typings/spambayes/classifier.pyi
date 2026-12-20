from collections.abc import Iterable

class WordInfo:
    spamcount: int
    hamcount: int
    def __init__(self) -> None: ...

class Classifier:
    WordInfoClass: type[WordInfo]
    wordinfo: dict[str, WordInfo]
    nspam: int
    nham: int
    def __init__(self) -> None: ...
    def chi2_spamprob(self, wordstream: Iterable[str]) -> float: ...
    def probability(self, record: WordInfo) -> float: ...
