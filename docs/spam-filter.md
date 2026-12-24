# Spam filter

- SoloMail files each delivery in `INBOX` or in `Junk` by a statistical filter, which is its one filter of a message's content. The filter judges each message that the checks of [Receiving mail](receiving-mail.md) accept, and each message that it judges reaches a mailbox, so a wrong verdict costs one move of the message.
- The filter scores a message as [SpamBayes](https://github.com/smontanaro/spambayes) does, with Gary Robinson's token probabilities and Fisher's method ([A Statistical Approach to the Spam Problem](https://www.linuxjournal.com/article/6467)). The counts are in the units of [Training](#training). Let `spamTotal` be the units of spam in the training and let `hamTotal` be the units of ham. Let `spam` be the units of the spam messages that hold a token and let `ham` be the units of the ham messages that hold it. Let `spamRatio` be `spam` / `spamTotal`, let `hamRatio` be `ham` / `hamTotal`, and let `messages` be (`spam` + `ham`) / 2. The token's probability is (`strength` · `assumedProbability` + `messages` · `spamRatio` / (`spamRatio` + `hamRatio`)) / (`strength` + `messages`). The `strength` of 0.45 and the `assumedProbability` of 0.5 are `unknown_word_strength` and `unknown_word_prob` of SpamBayes's Options.py.
- Of the message's tokens that the training holds, the 150 count whose probability lies farthest from 0.5, each at least 0.1 from it, which are SpamBayes's `max_discriminators` and `minimum_prob_strength`. Where two tokens at one distance stand at the cut, the one below 0.5 counts. Let `degreesOfFreedom` be twice the number of the tokens that count. Let `chiSquareTail`(x, `degreesOfFreedom`) be the probability that a chi-square variable with `degreesOfFreedom` degrees of freedom is at least x, which is exp(−x/2) times the sum of (x/2)^i / i! for i below `degreesOfFreedom` / 2. Let `chiSquare` be −2 times the sum of the logarithms of the probabilities that count, and let `complementChiSquare` be −2 times the sum of the logarithms of one minus each. The score is (1 + `chiSquareTail`(`chiSquare`, `degreesOfFreedom`) − `chiSquareTail`(`complementChiSquare`, `degreesOfFreedom`)) / 2, and the standard library's `math` gives its exponentials and logarithms.
- A score of 0.90 or more is the verdict `spam`, and its message goes to `Junk`. A score of 0.20 or less is `ham`, a score between the two is `unsure`, and both leave the message in the mailbox that DMARC chose. The two numbers are SpamBayes's `spam_cutoff` and `ham_cutoff`.
- The verdict is `untrained`, with the message's mailbox left as it is, until the training holds 100 messages of spam and 100 of ham. The number is SoloMail's own, from the last table of [Measurements](#measurements).
- Each delivery carries its verdict in a `Solomail-Spam-Filter` header under its `Authentication-Results` header, as in `spam score=0.9731`, `unsure score=0.5120`, `ham score=0.0004`, and `untrained`. The header's name begins with the server's name in place of `X-` (RFC 6648). The one header of that name is the server's own (see [Receiving mail](receiving-mail.md)).

## Tokens

- The tokenizer reads the first 262,144 bytes of a message and returns at most 1,000 tokens, each once and each of at most 64 bytes, in the message's order. A token is a tag, a colon, and a text.
- A word is what stands between white space, in lower case. A word of 3 to 12 characters is a token. A longer word is a token under its tag with `-long`, of the word's first character and its length rounded down to tens, as in `body-long:c10`. The filter drops a shorter word. The word lengths and the token for a long word are those of SpamBayes's tokenizer, which also tags a token with its origin.
- The header gives the words of `Subject` as `subject:`, and for each address of `From`, `To`, and `Cc` the words of the display name and the whole address and domain as one token each, as in `from-name:`, `to-address:`, and `cc-domain:`. Encoded words (RFC 2047) are decoded first.
- The tokenizer reads the MIME structure as FETCH does (see [IMAP](imap.md)) and decodes base64 and quoted-printable. Each text part gives its words as `body:` and its charset label as `charset:`. Every other part gives its media type as `attachment-type:`, and each part gives the words of its file name as `attachment-name:`, where a dot, a hyphen, an underscore, a parenthesis, and a bracket part the words. A message inside a message gives the tokens of its parts.
- Each byte sequence of a text that is valid UTF-8 is read as UTF-8, and every other byte as its ISO-8859-1 character, whatever the charset label says. The standard library holds the tables of these charsets alone. Text in another charset therefore gives the same tokens in each message that holds it, in characters other than the sender's.
- An HTML part gives the words that a browser shows: the tokenizer removes comments, scripts, and style sheets, puts a space for each tag that breaks a line, removes every other tag, so a tag inside a word leaves the word whole, and decodes the character references. Text that a style hides counts as shown text.
- Each `http` and `https` URL of a text part gives its host as `url:`, without a user name and a port, and a host of three or more labels also gives its last two.
- The server's own `Authentication-Results` header gives each result twice, alone and with the From domain, as in `authentication:dmarc=fail` and `authentication:example.org dmarc=fail`. Mail from one domain therefore trains apart under each of its SPF, DKIM, and DMARC results. The tokens come from the header under the server's own name, which is the one that the server wrote (see [Receiving mail](receiving-mail.md)).

## Training

- The filter learns from the IMAP commands of the user. A message that COPY or MOVE brings into `Junk` trains as spam. A message that COPY or MOVE takes from `Junk` to a mailbox other than `Trash` trains as ham. A message in `INBOX` that gains the `\Seen` flag, from STORE or from a FETCH of its text, trains as a message that the user read.
- A STORE that gives a message the `$Junk` keyword trains it as spam, and one that gives it `$NotJunk` without `$Junk` trains it as ham, in each mailbox.
- A message of spam or of ham counts two units, and a read message counts one unit of ham, which is half a message. Half is SoloMail's own choice: a person reads spam as well and may delete it without a move to `Junk`, so a read message is weaker evidence than a filed one, and two read messages weigh as much as one that the user took out of `Junk`.
- The state names what each message is trained as, under the SHA-256 of the bytes that the tokenizer reads. Spam and ham each replace the message's earlier training, whose counts leave the state, so a message that the user read and then moved to `Junk` counts as spam alone. A read trains only a message without a training. A command that repeats a training changes nothing.
- A move to `Trash`, an expunge, an APPEND, and the filter's own verdict leave the training as it is. The training therefore holds the user's verdicts alone, and a delivery to `Junk` joins it once the user moves the message out.

## State

- `.spam-filter.json` in the data directory holds the training with the mode 0600: the counts of spam and of ham, each token's counts, and the trained messages. An IMAP command that changes the training writes the whole file once, through a synced rename as a mailbox's state (see [Storage](storage.md)).
- A delivery reads the counts in memory under the filter's lock. A training holds that lock while it changes the counts, evicts, and encodes the state, and it writes the file outside of the lock.
- The state holds 100,000 tokens at most. A training that passes the limit leaves 90,000: the tokens with the fewest counts go first, and among those the ones whose last training is the oldest. A spam or ham message adds 2 to a token's count and a read message adds 1, so a token of two spam messages outlasts each token of one, such as the 1,000 tokens of one message of random words.
- The state holds 50,000 trained messages at most, and a training that passes the limit leaves the 45,000 newest. A later command trains a message that left the state as a message without a training.
- A missing file is an untrained filter. A file that SoloMail fails to read or that is outside of the format gets a new name, which ends in `.set-aside-` and the time, the log names the failure, and the filter starts untrained.

## Measurements

`go run ./client-tests spam-corpus` fetches two corpora into a temporary directory and runs `TestSpamCorpus` on each. The test trains through the files as the server does, under the limits above, and scores each tenth of a corpus with a filter that the other nine tenths trained. The corpora's messages hold the headers of their own deliveries alone, so the measurement covers every token except the authentication results. A run on the development machine gave these verdicts for the 6,046 messages of the [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/):

| Set | Messages | `spam` | `unsure` | `ham` |
| --- | --- | --- | --- | --- |
| `easy_ham` | 2,500 | 0 | 4 | 2,496 |
| `easy_ham_2` | 1,400 | 0 | 3 | 1,397 |
| `hard_ham` | 250 | 11 | 28 | 211 |
| `spam` | 500 | 482 | 13 | 5 |
| `spam_2` | 1,396 | 1,340 | 50 | 6 |

The same run gave these verdicts for the 5,172 messages of the first set of [Enron-Spam](https://www2.aueb.gr/users/ion/data/enron-spam/), whose messages are a subject and a body without a header:

| Set | Messages | `spam` | `unsure` | `ham` |
| --- | --- | --- | --- | --- |
| `ham` | 3,672 | 66 | 210 | 3,396 |
| `spam` | 1,500 | 1,430 | 69 | 1 |

The test also trains five filters on the first messages of a shuffled SpamAssassin corpus, for each size below, and scores the other messages with the minimum of 100 set aside:

| Messages of spam and of ham, each | Ham with the verdict `spam` | Spam with the verdict `spam` |
| --- | --- | --- |
| 10 | 5.0% | 65% |
| 20 | 5.8% | 77% |
| 50 | 4.6% | 88% |
| 100 | 2.1% | 88% |
| 200 | 1.0% | 92% |
| 500 | 0.6% | 95% |

`BenchmarkSpamFilterAtItsLimits` measured a filter at both limits on a message of 1,000 tokens on the development machine: about 0.2 ms for the tokens, 0.04 ms for the score, and 50 ms for a training, which writes a state file of 9.7 MB. The slowest message of the tokenizer's tests, 262,144 bytes of commas in a `To` field, took 0.3 seconds, and `TestTokenizeBoundsWhatItReads` requires its tokens within five seconds.
