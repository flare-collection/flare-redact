# FRS-1 — flare-redact portable redaction spec

**Status:** stable · **Revision:** FRS-1 · **Reference pack:** [`detectors.json`](./detectors.json) · **Schema:** [`detectors.schema.json`](./detectors.schema.json)

FRS-1 defines how a *detector pack* is written and how an engine must execute it,
in enough detail that six independent implementations (JavaScript/TypeScript,
Python, Go, Rust, Java and C#/.NET) produce **byte-identical output** for the
same input, options and pack. The [conformance corpus](./conformance/) is the executable form
of this document; a change that breaks it breaks the spec.

The reason for a spec rather than six ports is drift. Detection logic that lives
in six hand-maintained copies diverges within a release or two, and a redactor
that behaves differently per language is worse than no redactor, because the team
stops being able to reason about what leaves the process.

## Contents

- [1. Why a restricted regular-expression subset](#1-why-a-restricted-regular-expression-subset)
- [2. The pattern subset](#2-the-pattern-subset)
- [3. Detector fields](#3-detector-fields)
- [4. The scan algorithm](#4-the-scan-algorithm)
- [5. Overlap resolution](#5-overlap-resolution)
- [6. Confidence](#6-confidence)
- [7. Replacement modes](#7-replacement-modes)
- [8. Keyed transforms](#8-keyed-transforms)
- [9. Sensitive keys, allowlists and terms](#9-sensitive-keys-allowlists-and-terms)
- [10. Structured data](#10-structured-data)
- [11. Vaults and reversible redaction](#11-vaults-and-reversible-redaction)
- [12. Limits and failure modes](#12-limits-and-failure-modes)
- [13. Conformance](#13-conformance)
- [14. Deliberate deviations from the Node detector set](#14-deliberate-deviations-from-the-node-detector-set)

---

## 1. Why a restricted regular-expression subset

The target engines do not agree on the syntax or the semantics of a "normal"
regular expression:

| Construct | JavaScript | Python `re` | Go `regexp` (RE2) | Rust `regex` | Java `java.util.regex` | .NET `Regex` |
|---|---|---|---|---|---|---|
| Lookahead / lookbehind | yes | yes | **no** | **no** | yes | yes |
| Backreferences | yes | yes | **no** | **no** | yes | yes |
| `\b` | ASCII | **Unicode** | ASCII | **Unicode** | ASCII | **Unicode** |
| `\d`, `\w` | ASCII | **Unicode** | ASCII | **Unicode** | ASCII | **Unicode** |
| `\s` | +Unicode spaces | Unicode | **ASCII, no `\v`** | Unicode | **ASCII** | Unicode |
| `\p{L}` | with `u` flag | **unsupported** | yes | yes | yes | **BMP only** |
| `(?s:…)` scoped flags | **no** | yes | yes | yes | yes | yes |
| `.` | not `\n \r U+2028 U+2029` | not `\n` | not `\n` | not `\n` | **also not U+0085** | not `\n`, **one UTF-16 unit** |
| `$` without multiline | end of input | **also before a final newline** | end of input | end of input | **also before a final line break** | **also before a final newline** |

Every one of those rows is a silent behaviour difference — the kind that makes a
secret redacted on the Node service and passed through on the Python worker. FRS-1
removes the ambiguity by forbidding each divergent construct and providing an
explicit, engine-substituted replacement.

The subset is also RE2-safe by construction: no backtracking constructs means no
catastrophic backtracking, so a pack cannot introduce a ReDoS into a host process.

## 2. The pattern subset

A pattern **may** use:

- literals, and `.`, which matches any character except the four JavaScript line
  terminators `\n`, `\r`, U+2028 and U+2029 (an engine whose `.` differs spells
  the set out, for example `[^\n\r\x{2028}\x{2029}]`)
- character classes `[…]`, `[^…]`, ranges, and the escapes `\t \n \r \f \x0B \xHH \\ \. \* \+ \? \( \) \[ \] \{ \} \| \^ \$ \/ \-`
- groups `(…)` (capturing) and `(?:…)` (non-capturing)
- alternation `|`
- quantifiers `* + ? {n} {n,} {n,m}` and their lazy forms `*? +? ?? {n,m}?`; no count may exceed 1000,
  which is the largest repetition Go's RE2 accepts
- the two substitution tokens below

A pattern **must not** use:

- any lookaround — `(?=…) (?!…) (?<=…) (?<!…)` — use [`boundary`](#31-boundary) and [`reject`](#32-reject)
- backreferences `\1`, named groups, conditionals, atomic groups, possessive quantifiers
- the shorthands `\b \B \d \D \w \W \s \S` — write the class out (`[0-9]`, `[A-Za-z0-9_]`, `[ \t\n\x0B\f\r]`)
- `\p{…}` / `\P{…}` — use `{{L}}`
- inline flag groups `(?i)`, `(?s:…)` — use the `flags` field and `{{ANY}}`
- anchors `^` and `$` inside `pattern` (they are meaningful only in `reject`, `validators.pattern` and `mask.pattern`, where the spec fixes their semantics)

### Substitution tokens

Engines textually replace these **before** compiling, so the compiled automaton is
native and fast:

| Token | Meaning | JavaScript | Python | Go | Rust | Java | .NET |
|---|---|---|---|---|---|---|---|
| `{{ANY}}` | any single character, including line terminators | `[\s\S]` | `[\s\S]` | `(?s:.)` | `(?s:.)` | `(?s:.)` | a surrogate pair, or one unit that does not start a pair |
| `{{L}}` | any single Unicode letter | `\p{L}` | `[^\W\d_]` less No and Nl | `\p{L}` | `\p{L}` | `\p{L}` | `\p{L}`, or a surrogate pair from the astral letters |

`{{L}}` must not appear inside a character class — write `(?:{{L}}|[0-9.-])`
instead of `[{{L}}0-9.-]`. This is what lets the Python engine expand it to the
`[^\W\d_]` idiom, which is a complete class and cannot be nested.

.NET regular expressions match UTF-16 code units, where every other engine
matches code points. The .NET engine therefore translates the whole pattern:
an astral literal becomes its surrogate pair as one group, a class that holds
astral code points gains pair alternatives, and `.`, `{{ANY}}` and a negated
class consume a whole pair or none of it, so no match can start or end inside a
character.

### Flags

`flags` is `""` or `"i"`. Case-insensitive matching is Unicode simple case folding
(`CaseFolding.txt`, statuses C and S) with one addition: **i, I, İ (U+0130) and
ı (U+0131) are one class.** Simple folding keeps the two Turkish letters apart
from i, which would let `ŞİFRE`, `GİZLİ`, `MƏXFİ` and identifiers upper-cased
under a Turkish locale (`APİ_KEY`) past every keyword.

An engine whose regular expressions fold exactly rewrites a case-insensitive
pattern before compiling it: a literal i, I, İ or ı (also when written `\x49` or
`\x69`) becomes `[iIİı]`, and a character class that holds any of the four,
directly or inside a range, gains the other three, which for a negated class
keeps all four out. Python's `re.IGNORECASE` already treats the four as one class
and compiles the pattern unchanged.

| | case-sensitive | case-insensitive |
|---|---|---|
| JavaScript | `new RegExp(pattern, "gu")` | `new RegExp(rewritten, "giu")` |
| Python | `re.compile(pattern)` | `re.compile(pattern, re.IGNORECASE)` (never `re.ASCII`) |
| Go | `regexp.MustCompile(pattern)` | `regexp.MustCompile("(?i)" + rewritten)` |
| Rust | `RegexBuilder::new(pattern)` | `RegexBuilder::new(rewritten).case_insensitive(true)` |
| Java | `Pattern.compile(translated)` | `Pattern.compile(translated)`, the pattern spelled out with whole case classes |
| .NET | `new Regex(translated)` | `new Regex(translated)`, the pattern spelled out with whole case classes |

Java and .NET do not use their own case-insensitive flag, whose folding differs
from the spec's and changes with the runtime's Unicode version. Each ships the
closure of simple case folding (Unicode 17, plus the i class above) as a table
and translates a case-insensitive pattern into a case-sensitive one: every
literal becomes the class of characters that fold together with it, and every
class gains the members that fold into it.

These rules hold everywhere this document says *case-insensitive*: the pattern
and `reject` patterns of an `"i"` detector, a mask pattern with its own
`"flags": "i"`, `context` words, the `prefilter` test and `terms`. Validator
patterns are always case-sensitive.

### Anchored sub-patterns

Three fields hold patterns with fixed, engine-independent anchoring:

| Field | Semantics |
|---|---|
| `reject[]` | **prefix match** — the pattern must match starting at offset 0 of the captured value; it need not consume it |
| `validators[].pattern` | **full match** — the pattern must consume the entire (normalised) value |
| `mask.pattern` | **full match**, with `$1`…`$9` group references available in `replacement` |

Implementations wrap these themselves (`^(?:…)` and `^(?:…)$`, or `re.match` /
`re.fullmatch`). Because the wrapping is applied by the engine and never by the
pack author, Python's "`$` also matches before a trailing newline" behaviour is
avoided: Python engines use `re.match` / `re.fullmatch`, which do not have it.
Java and .NET have the same `$` behaviour as Python and write the full-match
anchor as `\z`, which is the end of input only.

## 3. Detector fields

See [`detectors.schema.json`](./detectors.schema.json) for the machine-readable
contract. The fields that carry semantics beyond their names:

### 3.1 `boundary`

`{"before": <class>, "after": <class>}`. The character immediately *before* the
captured span must **not** belong to `before`'s class, and the character
immediately *after* must not belong to `after`'s class. The start and the end of
the input always satisfy a boundary.

| Class | Members |
|---|---|
| `word` | `[A-Za-z0-9_]` |
| `alnum` | `[A-Za-z0-9]` |
| `digit` | `[0-9]` |
| `hex` | `[0-9A-Fa-f]` |
| `base64` | `[A-Za-z0-9+/=]` |
| `base64url` | `[A-Za-z0-9_+/=-]` |
| `word_dash` | `[A-Za-z0-9_-]` |

Membership is tested on UTF-16 code units in JavaScript, Java and .NET, and on
Unicode scalar values in Python, Go and Rust; every class is ASCII-only, so the
two agree.

`{"before": "word", "after": "word"}` is the portable spelling of `\b…\b` for a
pattern that starts and ends with a word character.

**Escapes.** For every detector, boundary or not: when a span starts with one
of `b`, `f`, `n`, `r`, `t`, the character before it is a backslash preceded by an
even number of further backslashes, and the span's second character is in
`word`, the span starts one character later, and the `before` boundary counts as
met. In JSON text `Contacts:\nada@example.com` is a newline and
`ada@example.com`, not `nada@example.com`; reject and validators see the shorter
span.

### 3.2 `reject`

Prefix patterns evaluated against the captured value. Any match discards the
candidate. This replaces negative lookahead inside a pattern: `sk-(?!ant-|or-)…`
becomes `"pattern": "sk-…"` plus `"reject": ["sk-(?:ant|or)-"]`.

### 3.3 `validators`

Named, arity-fixed checks implemented natively by every engine. A candidate
survives only if **all** validators return true.

| Name | Check |
|---|---|
| `normalized_match` | remove every character matching `strip`, then full-match `pattern` |
| `luhn` | digits only; length within `[minDigits, maxDigits]` (defaults 2 / unbounded); Luhn sum ≡ 0 (mod 10) |
| `entropy` | Shannon entropy over Unicode code points ≥ `min` bits/symbol |
| `phone` | 8–15 digits; a value without a leading `+` needs ≥ 9 digits and must not end in a separated `19xx`/`20xx` year |
| `iban` | remove ASCII whitespace, `-`, U+00A0, U+2009 and U+202F; ISO 13616 mod-97 |
| `tckn` | Türkiye T.C. Kimlik No, two check digits |
| `cpf` | Brazil, two mod-11 check digits, rejects repeated digits |
| `dni` | Spain DNI/NIE control letter (mod 23) |
| `bsn` | Netherlands 11-test |
| `pesel` | Poland weighted mod-10 |
| `de_tax_id` | Germany ISO 7064 MOD 11,10 |
| `codice_fiscale` | Italy odd/even table checksum |
| `fr_nir` | France INSEE key = 97 − (n mod 97), Corsica 2A→19 / 2B→18 |
| `aadhaar` | India Verhoeff, first digit 2–9 |
| `tfn` | Australia weighted sum ≡ 0 (mod 11) |
| `cn_resident_id` | China ISO 7064 MOD 11-2 |
| `jp_my_number` | Japan weighted mod-11 |
| `us_ssn` | 3-2-4 digits separated by `-`, a space or nothing; never-issued ranges (area 0, 666, ≥ 900; group 0; serial 0) |
| `aba` | US routing 3-7-1 mod-10 |
| `nhs` | UK weighted mod-11, rejects repeated digits |
| `vin` | transliterated weighted mod-11, check character at position 9 |
| `cnp` | Romania, 13 digits, first digit 1–9; month 01–12, day 01–31; weights 2-7-9-1-4-6-3-5-8-2-7-9, mod 11, a remainder of 10 is written as 1 |
| `personnummer` | Sweden, separators `-` and `+` removed; a 12-digit value must start with 18, 19 or 20 and loses those two digits; 10 digits, month 01–12, day 01–31 or 61–91 (samordningsnummer), Luhn |
| `hetu` | Finland `DDMMYY`, century sign `-` `+` `A`–`F` `U`–`Y`, individual number ≥ 002, check character `0123456789ABCDEFHJKLMNPRSTUVWXY`[`DDMMYYNNN` mod 31]; upper case only |
| `fodselsnummer` | Norway, 11 digits; day 01–31 or 41–71 (D-number), month 01–12 or 41–52 (H-number); two mod-11 check digits, weights 3-7-6-1-8-9-4-5-2 and 5-4-3-2-7-6-5-4-3-2, a check of 10 is invalid |
| `be_national_number` | Belgium, 11 digits; month mod 20 ≤ 12 and month ≤ 52 (BIS numbers add 20 or 40), day unchecked; check = 97 − (first nine digits mod 97), or the same with a `2` prefixed (born from 2000) |
| `pt_nif` | Portugal, 9 digits starting 1, 2, 3 or 45 (a person); weights 9…2, check = ((11 − sum mod 11) mod 11) mod 10 |
| `za_id` | South Africa, 13 digits; month 01–12, day 01–31; citizenship digit (11th) 0–2; Luhn |
| `curp` | Mexico, 18 characters, upper case: 4 letters, `YYMMDD` (month 01–12, day 01–31), `H` or `M`, a state code, 3 consonants, a homoclave, a check digit; values 0–9, A–N = 10–23, O–Z = 25–36, weights 18…2, check = (10 − sum mod 10) mod 10 |
| `rut` | Chile, `.`, `-` and ASCII whitespace removed, upper-cased; 7–8 digits and a check character; weights 2…7 repeating from the right, 11 − (sum mod 11), with 11 → `0` and 10 → `K` |
| `cuit` | Argentina, 11 digits starting 20, 23, 24 or 27 (a person); weights 5-4-3-2-7-6-5-4-3-2; remainder 0 → 0, remainder 1 → 9, otherwise 11 − remainder |
| `nric` | Singapore `[STFG]` + 7 digits + letter, upper case; weights 2-7-6-5-4-3-2, plus 4 for T and G; letter from `JZIHGFEDCBA` (S, T) or `XWUTRQPNMLK` (F, G) at sum mod 11 |
| `amka` | Greece, 11 digits; `DDMMYY` with day 01–31 and month 01–12; Luhn |
| `uk_nino` | UK National Insurance number, spaces removed: prefix letters per HMRC (first not D F I Q U V, second not D F I O Q U V; never BG GB KN NK NT TN ZZ), 6 digits, suffix A–D; no checksum exists |

Adding a validator name is a spec revision, not a pack change: an engine that
does not know a name **must fail loudly** when loading the pack rather than
silently skipping the check. Failing open is how a redactor leaks.

### 3.4 `prefilter`

Case-insensitive literals. If none occurs in the subject, the detector is skipped
without running its pattern. A prefilter is only correct when **every** string the
pattern can match contains at least one of the literals; the conformance corpus
exists partly to catch a prefilter that is not.

### 3.5 `context`

`positive` / `negative` are searched (substring semantics, always case-insensitive)
in the window of `window` characters — default 80 — on each side of the captured
span. See [§6](#6-confidence).

## 4. The scan algorithm

For a subject string *S* and a resolved, ordered detector list *D*:

1. **Invisible-character normalisation.** If *S* contains any character of
   General_Category Cf (zero-width spaces and joiners, the soft hyphen, bidi
   marks and isolates, invisible operators, tag characters), or U+034F or
   U+180E, build *S′* with those removed, whole code points, plus an index map
   back to *S*. Engines use their own Unicode version, so a character added to Cf
   recently may be stripped by one and not another.
   Otherwise *S′* = *S*. All matching happens on *S′*; every offset reported is
   translated back to *S*, and the reported value is the slice of *S* — so
   `p a s​s w o r d` is caught and the original characters are what get
   replaced.
2. For each detector *d* in *D*, **in pack order**:
   1. If `prefilter` is set and none of its literals occurs in *S′*, compared
      case-insensitively ([§2](#flags)), skip *d*. A prefilter only saves work: it
      must never skip a detector whose pattern would match. An engine may skip
      *d* by any other test that keeps that guarantee, for example a minimum
      match length or characters every match must contain, worked out from
      `pattern`. The findings must be the same as without the test.
   2. Scan *S′* left to right for successive non-overlapping matches of `pattern`.
   3. For each match:
      1. Take the span of capture group `capture` (0 = whole match). If the group
         did not participate, discard the candidate.
      2. Apply `boundary` against the neighbours of that span in *S′*.
      3. Apply `reject` against the captured value.
      4. Apply `validators` against the captured value.
      5. Compute confidence ([§6](#6-confidence)); discard if `< minConfidence`.
      6. Translate the span to *S* and emit a candidate. Where it ends with the
         closing brackets after a JSON number, it ends with the number instead
         ([§7](#7-replacement-modes)).
      7. **A discarded candidate does not rewind the cursor**: scanning resumes at
         the end of the match that produced it. This is what makes the traversal
         order deterministic and identical in a backtracking engine and in RE2.
3. Append candidates from the semantic provider, if the host supplied one.
4. Resolve overlaps ([§5](#5-overlap-resolution)).
5. Return the surviving candidates sorted by `start`, then `end`.

`redact` walks the result once, copying the text between candidates and emitting
the replacement for each — one pass, no nested replacement, and a replacement can
never itself be re-scanned.

## 5. Overlap resolution

Candidates from different detectors routinely cover the same or overlapping text
(`sk-or-v1-…` is both an OpenRouter key and a high-entropy string; an IBAN is also
a run of alphanumerics). FRS-1 picks the **maximum-weight set of non-overlapping
candidates** — weighted interval scheduling — rather than "first detector wins",
because first-wins depends on pack ordering and produces different masking for the
same secret depending on what else is nearby.

```
weight(c) = riskWeight(c.risk) + 10 × c.priority + c.confidence + (c.end − c.start) / 1e6

riskWeight: critical = 1e9, high = 1e6, medium = 1e3, low = 1
```

The algorithm:

1. Sort candidates by `end`, then `start`, **stably** — insertion order (pack
   order, then left-to-right match order) breaks remaining ties.
2. For each *i*, binary-search `p[i]` = the greatest *j* < *i* with `end[j] ≤ start[i]`.
3. `best[i] = max(best[i−1], weight(i) + best[p[i]+1])`.
4. Walk back from the end, taking *i* when `weight(i) + best[p[i]+1] > best[i−1]`.

Every step is integer/IEEE-754 double arithmetic with a fixed evaluation order, so
all six engines compute the same sums. Sort stability is guaranteed by the
library in all six cases (`Array.prototype.sort`, `sorted`, `sort.SliceStable`,
`slice::sort_by`, `List.sort`, LINQ `OrderBy`).

A single candidate short-circuits: with fewer than two candidates the list is
returned unchanged.

## 6. Confidence

```
score = detector.confidence
if context.positive matches the window:  score += 0.06
if context.negative matches the window:  score −= 0.25
if refineConfidence and detector.refine: score += (P(secret) − 0.5) × 0.4
score = clamp(score, 0, 1)
```

`P(secret)` comes from the logistic model carried in the pack's `confidenceModel`.
Its 14 features are computed over the captured value plus a window of 64
characters on each side of it:

`log2Len`, `entropy`, `fracLower`, `fracUpper`, `fracDigit`, `fracSymbol`,
`fracHex`, `vowelFrac`, `classTransitionRate`, `hasMixedClasses`, `maxRunFrac`,
`structuredHexId`, `ctxSecret`, `ctxBenign`.

Feature extraction is defined over UTF-16 code units in JavaScript, Java and
.NET, and over Unicode scalar values in Python, Go and Rust; the features are ASCII-classifying, and `entropy`
is defined over code points in every engine, so the vectors agree for any input.
The model only ever moves a score that a detector opted into with `refine: true`,
and only when the host passes `refineConfidence`. Checksum-validated detectors
never opt in — they are already certain.

The value and the windows are taken from the input *S* around the reported span
(so a zero-width character inside them counts), measured in the unit of offsets
(UTF-16 code units in JavaScript, Java and .NET, characters in Python, Go and
Rust) and clipped at the ends of
the input; a detector's `context.window` (80 when absent) is measured the same
way.
`ctxSecret` and `ctxBenign` are 1 when the window contains one of these words
with neither neighbour in `[A-Za-z0-9_]`, compared with ASCII-only case folding
(A-Z against a-z and nothing else, so `ſecret` does not count):

| Feature | Words |
|---|---|
| `ctxSecret` | `secret`, `api[_-]?key`, `apikey`, `token`, `password`, `passwd`, `pwd`, `auth`, `authorization`, `bearer`, `access[_-]?key`, `private[_-]?key`, `client[_-]?secret`, `credential`, `signing[_-]?key` |
| `ctxBenign` | `uuid`, `guid`, `sha1`, `sha256`, `sha512`, `md5`, `hash`, `digest`, `etag`, `checksum`, `commit`, `revision`, `request[_-]?id`, `trace[_-]?id`, `correlation[_-]?id`, `span[_-]?id`, `object[_-]?id`, `content[_-]?id`, `version`, `colou?r`, `slug`, `filename` |

## 7. Replacement modes

| Mode | Replacement |
|---|---|
| `mask` (default) | the detector's `mask` strategy |
| `label` | `[REDACTED:<detector id>]` |
| `hash` | `<detector id>_<HMAC-SHA256(secret, value) truncated to 16 bytes, lowercase hex>` |
| `pseudonym` | keyed, shape-preserving character substitution ([§8](#8-keyed-transforms)) |
| `surrogate` | a type-consistent synthetic value ([§8](#8-keyed-transforms)) |

Mask strategies:

| `type` | Result |
|---|---|
| `fixed` | `text` |
| `keepPrefix` | `value.length ≤ n` → `***`, else first `n` characters + `***` |
| `keepLast` | digits only; last `n` digits, prefixed by `**** ` repeated `ceil((digits − n) / 4)` times, trimmed |
| `keepThroughSeparator` | everything up to and including the `count`-th `separator`, + `***` |
| `replace` | full-match `pattern` → `replacement` with `$1`…`$9`; if the value does not fully match, the value is returned unchanged |

A host-supplied `mask` string or function overrides the strategy for every
detector, and takes precedence over `mode`.

**Context.** Some matches carry text that is not the secret: the key name in
`DB_PASSWORD=hunter2`, the scheme in `Authorization: ApiKey k`, the user in a
URL, the quotes around a JSON value. A `replace` mask marks this with
`"context": true`; its `replacement` must then be `$1`, a text without `$` such
as `***`, and optionally `$2` (a pack that sets it on any other mask is invalid). When `pattern` fully matches the
value, group 1 is a prefix of it, group 2 (empty when the replacement does not
use it) is a suffix of it, and the two together are shorter than the value,
the text between them is the **secret**. The `label`, `hash`, `pseudonym` and
`surrogate` modes then keep the prefix and suffix and apply to the secret
alone, so `DB_PASSWORD=hunter2` becomes `DB_PASSWORD=[REDACTED:generic_assignment]`
and `{"api_key":"k"}` stays valid JSON. Otherwise they apply to the whole
value. The `mask` mode, a host-supplied mask, and findings are unaffected.

**Numbers in JSON text.** A string may hold JSON, whole or in part: a log line, a
request body. A mask is not a JSON number, so `{"pan":4111111111111111}` must
become `{"pan":"**** **** **** 1111"}`. White space here is space, tab, LF and CR,
and a *number* is `-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?`. For a candidate, let *p*
be its start, or the end of its prefix when the detector's mask has context. The
**bare number at** *p* is the number that holds *p* and starts where the run of
characters `[0-9+.eE-]` around *p* starts (at most 64 characters before *p*), if
`,`, `}` or `]` comes after it and any white space, and one of these holds:

- Before it, past any white space and `[`, comes `:`, and before that, past any
  white space, a `"`. The quote *q* is `"`. When a `\` stands in front of that `"`
  (JSON inside a string), *q* is `\"`; when two do, there is no bare number.
- Before it and any white space comes `[` or `,`, *S* is a JSON document
  ([§11](#11-vaults-and-reversible-redaction)) and the number is outside its
  string literals. The quote *q* is `"`.

Two rules use it:

1. *End of a finding.* An unquoted value runs up to white space, a quote or a
   comma, so in `{"password":12345678}` it takes the bracket along. When the mask
   has context and the candidate ends in one or more `}` or `]`, optionally
   followed by one `"`, take the candidate without them. If its secret is exactly
   the bare number there, by the first condition alone, the candidate ends with
   the number. The confidence, the allowlist and the reported span see the
   shorter value.
2. *Quotes.* Take a candidate that ends in a digit, whose replacement starts with
   its prefix, and whose bare number at *p* starts no earlier than the previous
   candidate ends, ends no earlier than this one and no later than the next one
   starts. Then `redact` replaces the whole number: with the part of it before
   *p*, the replacement after the prefix, and the part of it after the candidate.
   That text goes between two *q*, unless it is itself a number without a leading
   zero, as a pseudonym or a surrogate can be.

A vault does not add quotes: a placeholder must restore to the same text, and a
number in quotes would come back as a string. A sentence can hold
`[4111111111111111, 2]` too, which is why an array element counts only in a JSON
document or as the first element under a member name.

## 8. Keyed transforms

All keyed output derives from HMAC-SHA256 with the host's `transformSecret`. An
empty secret is an **error**, not a silent fallback to unkeyed output.

```
deriveBytes(secret, context, n):
    out = b""
    counter = 0
    while len(out) < n:
        out += HMAC-SHA256(secret, context + "\x00" + str(counter))
        counter += 1
    return out[:n]
```

- **`hash`** — `HMAC-SHA256(secret, value)[:16]` as lowercase hex, prefixed with
  the detector id and `_`.
- **`pseudonym`** — `deriveBytes(secret, "pseudonym:" + value, len(value))`; each
  character is replaced by `alphabet[byte % len(alphabet)]` where the alphabet is
  `a–z`, `A–Z` or `0–9` matching the original character's class. Any other
  character is passed through, so shape (length, punctuation, separators) survives.
  This is **not** format-preserving encryption and is **not** reversible; it is a
  deterministic pseudonym.
- **`surrogate`** — type-consistent synthetic data, per detector id:
  `email` → `user_<HMAC[:6] hex>@example.invalid`; `credit_card` → digit
  substitution with a recomputed Luhn check digit; `phone` → digit substitution;
  `person_name` → a name from the fixed given/family lists; `street_address` →
  `<number> <street> Street`; anything else falls back to `pseudonym`.

Indexing is by **Unicode scalar value** in Python, Go and Rust, and by UTF-16 code
unit in JavaScript, Java and .NET. The alphabets are ASCII and non-ASCII
characters are passed through unchanged, so the outputs agree for every input
without an astral-plane character (one outside the Basic Multilingual Plane).
After such a character the two groups advance the keystream by different
amounts and the rest of the value differs. The `deriveBytes` length is the
length in the engine's own unit; a pack that needs cross-language identical
pseudonyms for astral-plane input should mask those detectors instead.

## 9. Sensitive keys, allowlists and terms

- **`redactKeys`**: when a structured input has a value under a key that is
  sensitive by name, the value is replaced without pattern matching, whatever
  its type (see *Values under a sensitive key* below). Keys are
  compared in a **normalised form**: İ and ı become i, every character takes its
  simple lowercase mapping (`UnicodeData.txt`), then ς becomes σ and ſ becomes s.
  A locale-free full lowercase (`toLowerCase`, `str.lower`) differs from simple
  lowercasing only in İ and the final-sigma rule, both of which this form erases,
  so `ŞİFRE`, `GİZLİ`, `ΚΩΔΙΚΌΣ` and `APİ_KEY` are recognised by every engine.
  The default test is that the normalised key fully matches `SENSITIVE_KEY_RE`
  and does not fully match `NON_SECRET_TOKEN_KEY_RE`, or equals a multilingual
  keyword in normalised form:

  ```
  SENSITIVE_KEY_RE =
    [\s\S]*(?:pass(?:word|wd|phrase)|secret|token|credentials?|cookies?|mnemonic
      |(?:api|app|application|access|secret|private|encryption|decryption|signing|master|client|consumer|account|service|service[_. -]?role|admin|auth
      |session|cookie|server|license|licence|webhook|deploy|integration|subscription|shared|hmac|jwt
      |azure[_. -]?storage|pagerduty[_. -]?routing)[_. -]?keys?
      |secret[_. -]?key[_. -]?base
      |session[_. -]?id|credit[_. -]?card|card[_. -]?number|connection[_. -]?string
      |(?:seed|recovery)[_. -]?phrase)
    |(?:[\s\S]*[_. -])?(?:pass|auth|authorization|bearer|csrf|xsrf|jwt|pin|otp
      |totp|hotp|cvv2?|cvc|ssn|dsn|creds|pwd)
  NON_SECRET_TOKEN_KEY_RE =
    [\s\S]*(?:next|page|continuation|pagination|cursor|sync|resume|max)[_. -]?token
  ```

  (line breaks are for reading; the pattern has none). The first branch is a key
  that *ends* with a credential word whatever comes before it, so `db_password`,
  `DbPassword`, `accessToken`, `apiSecret` and `aws_secret_access_key` match;
  camel case needs no splitting because the key is already lower case. Names in
  `KEY` count only with a word in front that makes them a credential: `cache_key`,
  `primary_key`, `routing_key` and a bare `key` name data. `generic_assignment`
  finds the same names in text, written without a space. The second
  branch takes short words only whole or after `_`, `-`, `.` or a space, so
  `db_pass` and `user_pin` match while `compass` and `spin` do not. Look-alikes
  such as `author`, `monkey`, `keyboard`, `publicKey`, `tokenizer`, `max_tokens`
  and `secret_name` do not end in a listed word, and `NON_SECRET_TOKEN_KEY_RE`
  keeps pagination cursors (`next_token`, `nextPageToken`) readable. `[\s\S]`
  is used instead of `.` so that every engine treats line terminators in a key
  the same way. A host-supplied list of key names is compared the same way as
  the keywords: exact equality in normalised form.
  The finding is reported as detector `sensitive_key`, risk `critical`,
  confidence `0.98`.

  *Values under a sensitive key.* Everything reachable from such a value is
  sensitive, at any depth and whatever the nested member names are:

  | Value | Result |
  |---|---|
  | string | replaced |
  | number | replaced as if it were a string holding its decimal text |
  | binary data (a byte array or buffer) | replaced as if it were a string holding its bytes in lowercase hex |
  | UUID, where the language has a type for one | replaced as if it were a string holding its canonical lowercase form |
  | object, map, array, set | each string, number and binary value inside it replaced the same way; member names stay |
  | error | its message replaced; its own fields as for an object |
  | any other object the engine cannot open into fields (a class instance without enumerable fields, an enum, a URI) | replaced as if it were a string holding the text the language prints for it |
  | boolean, null, date, time span | kept |

  Each replaced value is its own `sensitive_key` finding, at its own path
  (`cookie.value`, `password[1][0]`), and the allowlist is consulted with the
  text above: an allowed string is scanned like any other string, an allowed
  number, byte array or UUID is kept. A vault mints a placeholder for that text, so a
  number restores as its decimal text. Booleans and null cannot carry a
  credential, and masking them would change meaning (`hasPassword: true`).

  The decimal text of a number: an integer type gives its digits, with `-` in
  front when it is negative. A floating-point value gives ECMAScript
  `Number::toString`: the shortest digits that round-trip, written out in full
  from 10<sup>-6</sup> up to below 10<sup>21</sup> (`1000`, `0.000012`,
  `123456789012345680000`) and in exponent form outside that range (`1e-7`,
  `1.5e+21`); negative zero gives `0`, and `NaN` and the infinities give `NaN`,
  `Infinity` and `-Infinity`.

  A value reached both under a sensitive key and elsewhere is masked only in
  the sensitive position: engines that preserve shared references keep one
  copy for each.
- **`allow`** — exact values (or a host regular expression) that are never
  redacted. Tested against the raw slice *and* against the invisible-character-normalised
  slice, so `​`-padded look-alikes cannot slip past an allowlist entry.
- **`terms`**: host-supplied literals, reported as detector `custom_term` and
  prepended to the detector list, so they take part in overlap resolution like any
  other candidate. They are ordered longest first by character count, equal
  lengths keeping the caller's order. Scanning *S′* left to right, at each
  position the first term in that order that matches there (case-insensitively
  per [§2](#flags) unless `termsCaseSensitive` is set) and whose neighbours are
  not a letter, a combining mark, a number (general categories L, M and N) or `_`
  is taken, and the scan resumes after it; when none is, the scan moves on one
  character. That is what a backtracking engine does with
  `(?<![\p{L}\p{M}\p{N}_])(?:t1|t2|…)(?![\p{L}\p{M}\p{N}_])`. An engine without
  lookaround checks the neighbours itself and, when they fail, tries the
  remaining terms at the same position before moving on. Marks belong to the
  word, so `राज` does not match inside `राजा`. A match is replaced by its own
  term's `replace` text, or `***`.

## 10. Structured data

Redacting a structure is defined as redacting every string reachable from it:

- values of objects, dicts and maps, array/list elements, set members
- the keys of a host map type other than the JSON object model (a JavaScript `Map`)
- error/exception messages
- the string form of URLs and query strings

The member names of a JSON object are field names and are never redacted, in
whatever type an engine uses for one: a JavaScript object, a Python `dict`, a Go
`map[string]any`, a `serde_json::Map`. Cycles are visited once. Non-string leaves (numbers, booleans, null, binary
buffers, dates) are returned as-is; a redactor that stringifies numbers changes
meaning, and a redactor that walks binary blobs wastes the caller's CPU. The one
exception is a value under a sensitive key ([§9](#9-sensitive-keys-allowlists-and-terms)),
where numbers and binary data are replaced too.

Finding paths use the host language's natural notation: `user.contact.email`,
`items[0].token`, `headers.<map-key:0>`.

**Traversal order is observable**, because it fixes the order of findings and the
order in which a vault mints placeholders. Sequences are visited in index order.
Mappings are visited in insertion order where the language preserves it
(JavaScript objects, Python dicts, `serde_json::Map` with `preserve_order`) and
in ascending key order where it does not (Go maps). JavaScript objects are an
exception to insertion order: they list integer-like keys (`"2"`, `"10"`) first,
in numeric order. The conformance corpus only contains mappings whose insertion
order already equals their sorted key order and has no integer-like keys, so the
rules cannot disagree on it; outside the corpus, treat mapping traversal order as
unspecified and do not depend on it.

Numbers come from the host's JSON parser. JavaScript and Go read every number as
a 64-bit float, so an integer above 2^53 under a sensitive key is hashed or
stored in a vault as its rounded value there and exactly elsewhere. Send such ids
as strings when engines must agree.

**Empty strings in typed options.** Go's `Options.Mask` and `Term.Replace`, and
Rust's `Term::replace`, are plain strings in which empty means "not set", so an
empty mask or term replacement gives `***` there and deletes the match in the
other engines. Go's `Finding.Value` is omitted when empty, so an empty value
under `includeValues` has no `value` field in Go.

## 11. Vaults and reversible redaction

A vault mints a stable placeholder per distinct original value and remembers the
mapping, so the same secret gets the same placeholder everywhere in a session and
`restore` puts the originals back — the round trip that makes "send a prompt to a
model without sending the data" work.

- Default placeholders are **opaque**: `[FR_<DETECTOR_ID>_<12 random bytes, hex>]`,
  the bytes drawn from a cryptographically secure generator.
  They carry no counter, so an observer cannot tell how many distinct values a
  session has seen or which appeared first.
- **Keyed** placeholders are opaque placeholders whose 12 bytes are the first
  12 bytes of `HMAC-SHA256(key, detector_id + U+0000 + value)` over UTF-8, in
  place of random bytes. The same key gives a value the same placeholder in
  every vault, so a conversation redacted again on each call keeps its text
  (and an LLM provider's prompt cache). Each vault still restores only the
  values it minted. Vector: key `kkkkkkkkkkkkkkkk`, detector `email`, value
  `ada@example.com` gives `[FR_EMAIL_8e0f42519dbd99760494db05]`. A custom
  placeholder function or `readable` style takes precedence over a key.
- `readable` placeholders (`[EMAIL_1]`) are predictable and are for local
  debugging only.
- A placeholder stands for the **secret** of a match whose mask is marked
  `context` ([§7](#7-replacement-modes)): the prefix and suffix stay in the text
  and the vault stores only the secret. `GITHUB_TOKEN=ghp_…` becomes
  `GITHUB_TOKEN=[FR_GENERIC_ASSIGNMENT_…]`, so a model still sees which variable
  holds a value, and the placeholder alone restores to the value alone.
- Text that went through the vault before can hold its placeholders. Those in a
  captured value stay where they are: from left to right, the longest one the
  vault holds at that moment where several match at one position. Each piece
  before, between and after them that is not empty is then looked up and stored on
  its own and gets a placeholder of its own, so `[X_1]-x9` becomes `[X_1][X_2]`. Nothing
  stored is longer than the input, and text redacted twice needs one restore.
- A value the vault holds is also hidden where no detector recognises it, by the
  rule for known values below.
- Restoration replaces the longest placeholders first, so a placeholder that is a
  prefix of another cannot clobber it.
- A generator that mints a duplicate placeholder for two different values is an
  error; silently merging them would restore the wrong secret.

**Known values.** Many detectors need the text around a value: `password:
hunter2xyz` is a secret, `hunter2xyz` on its own is not. So once the detectors,
sensitive keys and paths have run over the whole input of a `redact` call, the
vault goes over every string of the result again and replaces each occurrence of
an original it holds with that original's placeholder. That covers originals
stored by earlier calls and originals found later in the same input.

- An original is searched for when it has at least 8 characters (code points), or
  6 or 7 that are not all letters or combining marks (general categories L and M).
  Shorter values and short plain words turn up in ordinary text. An original of
  more than 8,192 characters is not searched for, which bounds the work.
- The match is exact and case-sensitive. Where the original starts with a word
  character (here only `A` to `Z`, `a` to `z`, `0` to `9` and `_`), the character
  before the occurrence is not one; where it ends with one, the character after
  is not one. Other letters do not count, because many languages write a value
  and their own words together: `hunter2xyz로`, `设为hunter2xyz了`.
- Text before the occurrence that ends in an escape is never a word character,
  in any string: `b`, `f`, `n`, `r` or `t` after a backslash, or `u` and four hex
  digits after a backslash, that backslash preceded by an even number of further
  backslashes. In JSON text `done:\nhunter2xyz` is a newline and `hunter2xyz`.
- Each string is scanned left to right. At each position the longest placeholder
  of the vault or searched original that matches there is taken, and the scan
  resumes after it. A placeholder stays as it is, so text inside one is never
  replaced.
- In a string that is a JSON document (defined next), the JSON-escaped form of
  each original is searched for in place of the original; the two edge tests
  still look at the first and last character of the original itself. There an
  occurrence never starts right after a backslash that begins an escape, so no
  escape is cut in half, and it always lies inside a string literal, so a number
  stays a number and the document stays valid. Other spellings of the same text,
  such as `\/` or a letter written as `\uXXXX`, are not looked for.
- The strings visited are those of [§10](#10-structured-data): member names,
  numbers and binary data stay as they are. So does a string directly under a
  member named exactly `role`, `type`, `status`, `tool_choice` or `truncation`
  when the whole string is an original the vault holds: model APIs read a fixed
  word there, such as `assistant`, and reject a request with another one.

**Restoring into JSON text.** Tool-call arguments and JSON-mode output are JSON
held in a string, and a placeholder in valid JSON can only sit inside a string
literal. A string being restored is a *JSON document* when, after any leading
JSON whitespace (space, tab, LF, CR), it starts with `{` or `[` and the whole
string parses as JSON. In a JSON document each original is inserted
**JSON-escaped**; every other string gets the original verbatim. Structured data
is restored one string at a time by the same rule. The escaped form is the
content of a JSON string literal:

| Original | Inserted as |
|---|---|
| `"` | `\"` |
| `\` | `\\` |
| U+0008, U+0009, U+000A, U+000C, U+000D | `\b`, `\t`, `\n`, `\f`, `\r` |
| any other code point below U+0020 | `\u00xx`, lowercase hex |
| a lone surrogate, where the host string can hold one | `\uxxxx`, lowercase hex |
| anything else | itself |

The document stays valid JSON, and a quote, backslash or control character in a
restored value cannot end its string and add or replace fields.

**Capturing from JSON text.** When a vault redacts a string that is a JSON
document, by the same test, it stores each captured value **decoded**. A capture
is decoded when it is valid content of a JSON string literal: no unescaped `"`,
no code point below U+0020, only the escapes `\"`, `\\`, `\/`, `\b`, `\f`, `\n`,
`\r`, `\t` and `\uXXXX`, and every surrogate written as `\uXXXX` part of a
high-low pair of such escapes. The stored original is then the text the content
denotes; any other capture is stored as captured. So a value redacted from JSON
text and restored into JSON text gets the same value back, escaped once (an
escape may change spelling: `\u0041` comes back as `A`), and restored into
other text it reads as the value itself. FlareFlow applies the same rule when it
mints a placeholder.

Streaming restoration holds back the longest proper prefix of any placeholder that
the emitted tail could still be starting, so a placeholder split across two chunks
is still restored exactly once. A stream restorer also has a JSON mode, which
inserts the escaped form, for streams whose text is JSON: tool-call arguments,
partial tool input, and output the request asked to be JSON.

## 12. Limits and failure modes

| Limit | Default | On breach |
|---|---|---|
| `maxInputLength` | 16 MiB per scanned string | error |
| `maxFindings` | 50 000 per scanned string | error |

`maxInputLength` counts UTF-16 code units, the unit JavaScript measures strings
in; the other engines compute the same count (a character above U+FFFF counts
twice), so an input is accepted or refused identically everywhere.

Both fail **closed** — an error, never a truncated or partially-redacted result.
A caller who receives a partially-redacted string has no way to know it, which is
exactly the failure mode a redactor must not have.

Engines must also reject, at pack-load time: an unknown `spec` revision, an
unknown validator or mask `type`, a pattern containing a forbidden construct, a
duplicate detector id, and a pattern that can match the empty string.

## 13. Conformance

[`conformance/cases.json`](./conformance/cases.json) holds inputs and options;
[`conformance/expected.json`](./conformance/expected.json) holds the required
output for each. Every implementation ships a test that runs the whole corpus:

| Implementation | Command |
|---|---|
| TypeScript / Node | `npm test` (`test/conformance.test.mjs`) |
| Python | `python -m unittest discover sdk/python/tests` |
| Go | `go test ./...` in `sdk/go` |
| Rust | `cargo test` in `sdk/rust` |
| Java | `mvn verify` in `sdk/java` |
| .NET | `dotnet test sdk/dotnet/FlareRedact.sln` |

The corpus covers each detector's positive and negative cases, overlap resolution,
zero-width evasion, every replacement mode, keyed transform vectors, structured
input, allowlists, terms, confidence thresholds and the limits.

Regenerate expectations with `npm run spec:conformance` after an intentional
behaviour change, and read the diff — an unexplained line in that diff is a bug
report.

## 14. Deliberate deviations from the Node detector set

The Node package's built-in `DETECTORS` remain the reference for the Node API;
`detectors.json` is the portable profile of them. Where they differ, it is on
purpose and listed here.

1. **`seed_phrase` (BIP-39 mnemonics) is not in FRS-1 v1.** Its validator needs the
   2048-word English wordlist, which is a 14 KB payload every SDK would embed for
   one opt-in detector. Node keeps it; a future revision may add a `wordlists`
   section.
2. **Trailing boundaries on dash-terminated tokens are stricter.** `\bxox[baprs]-[A-Za-z0-9-]{10,64}\b`
   in JavaScript requires a *word* character after a token ending in `-`, which
   truncates such tokens. FRS-1 uses `word_dash`, which does not.
3. **`coordinates` accepts a leading minus after a word character.** The JavaScript
   `\b-?` construction only permitted the minus after a word character, which is
   the opposite of what was intended.
4. **`person_name` matches `name is X` as `\s+is\s+`** rather than `\s*\bis\b\s*`,
   which requires the whitespace that the word boundary implied anyway.
5. **Whitespace inside patterns is the six ASCII space characters** `[ \t\n\x0B\f\r]`,
   not `\s`. The one exception is the group separator of a printed IBAN, which is
   a space, U+00A0, U+2009 or U+202F, because that is how banks and word
   processors print them. No other detector matches a non-breaking or ideographic
   space as a separator.
6. **`risk` and `confidence` are explicit on every detector** rather than inferred
   from tags and id substrings. The inferred values are preserved exactly; making
   them data removes a rule engines would otherwise have to reimplement.
7. **The `entities` recogniser is not in FRS-1 v1.** It is a scoring program over
   cue lists, name lists and context, not a set of patterns, so it does not fit a
   detector pack. Node runs it; other runtimes reach it through the gateway with
   `enable: ["entities"]`.
8. **Detector `context` words match anywhere in the window.** Node's built-in
   `phone` detector wraps its words in `\b`, so `xcall me at` raises a phone
   number's confidence by 0.06 under the pack and not in Node.
9. **A `boundary` checks the neighbours of a span; it never moves the span.**
   JavaScript's `\b` in front of a pattern that may start with `-`, `.` or `/`
   moves the start past those characters (`-ada@example.com` reports
   `ada@example.com`); FRS-1 keeps them. The difference is punctuation at the edge
   of a match that is redacted either way.

---

Copyright © Umud Hasanli. Released under the MIT licence with the rest of the
project. Ports are welcome — implement the spec, pass the corpus, open a PR.
