# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/jackrichies/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/jackrichies/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

A Node.js 22 program (`main.ts`, plain JavaScript) that masks API keys,
email addresses and 16-digit card numbers in a log — least CPU time wins.

**Bounty:** https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

## How it works

- Reads the one case file in `/input/<id>.in`, writes `/output/<id>.out`,
  byte-for-byte outside the replacements, applied in the brief's order:
  keys `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` → `[KEY]`, then emails
  `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` → `[EMAIL]`, then cards
  `\b(?:\d{4}[- ]?){3}\d{4}\b` → `[CARD]`.
- The log is handled as a latin1 string, one character per input byte.
  Every character the patterns name is ASCII and every byte of a
  multi-byte UTF-8 character is ≥ 128 — never a word character, never
  part of a match, written back unchanged — so the whole log skips UTF-8
  decoding and encoding.
- Keys and cards use the brief's regular expressions in equivalent form
  (`mfk|[sp]k` prefixes, the card's four groups unrolled); both patterns
  skip quickly over text that cannot match.
- The email pattern is the expensive regex: its local-part class matches
  most of a log, so the engine tries it almost everywhere. Instead,
  emails are found from the `@` signs (a few thousand in a 1.8 MB log)
  with the same leftmost-match semantics: a match for a given `@` starts
  at the start of the local-part run before it (or where the previous
  match ended), and ends after the letter run following the rightmost
  dot in the domain run that has at least two letters after it. Failed
  `@` signs are skipped; after a match, scanning resumes right after it,
  exactly like a global regex replace.
- Verified against the kit's four public examples byte-for-byte and
  fuzzed against the brief's three-replace reference on 13,050 cases
  (edge cases from the rules, character soup, structured tokens, random
  bytes, and valid UTF-8 text). On the 1.8 MB practice log the masking
  work takes about 10 ms of CPU warm versus about 76 ms for the three
  regex replaces, the email pass alone dropping from about 74 ms to
  about 3.5 ms.
