# Changelog

## 1.18.2 (2027-01-01)

### Leak fixed: phone numbers in log lines, and in every engine but JavaScript

This concerns you if you turn on `phone` or the `pii` tag, or use the `logs`,
`llm` or `gdpr` preset.

- **All engines:** a number followed by a date or another number came through.
  `+1 415 555 0132 2027-01-01T10:00:00Z` stayed as it was, because the pattern
  took in the date, counted too many digits and gave up. Now the number is masked
  and the date stays.
- **Python, Go, Rust, Java, .NET and the Fluent Bit filter:** many numbers with
  twelve digits were not found at all, such as `+919876543210`,
  `+447911123456`, `+994501234567` and `+91 98765 43210`. JavaScript found them.

The pattern now knows how long a number is for 76 calling codes, and accepts
`+91 (98765) 43210`, `(+1) 555-123-4567`, `+44 020 7946 0958` and no-break spaces.
It no longer reads `5,150.00` and the date on the next line of a bank statement as
a phone number. A short number in an unusual grouping right before a long number
can still be missed.

### Fixed

- Page cursors in text stay readable: `"nextPageToken":"abc"` inside JSON text and
  `next_token=abc` were masked, so an agent could not ask for the next page. As a
  field they already stayed. Their value is still scanned, and a Facebook
  `PAGE_TOKEN=EAA...` is still masked.
- `person_name` took one word too many. "My name is Maria Garcia and I" became
  "My name is [REDACTED PERSON] I"; now "and" stays. In a vault the same person
  gets the same placeholder in both sentences.

All six engines behave the same: 16 new conformance cases, 343 in all. Nothing that
1.18.1 found in names, IBANs or accounts on the 5,596 Gretel texts is lost; phone
numbers found there went from 598 to 611 of 885 in the portable engines.

For pack authors: a `replace` mask with `context` may use any fixed text, not only
`***` (`$1[REDACTED PERSON]$2`).

## 1.18.1 (2026-12-30)

### Leak fixed: credentials whose name ends in KEY

`DD_APP_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `NEW_RELIC_LICENSE_KEY`,
`SECRET_KEY_BASE` and Laravel's `APP_KEY` came through unmasked when the value had
no prefix a detector knows. Only a few names, such as `api_key` and `secret_key`,
were recognised. If you redact environment dumps, config files or API responses,
update. Now these count too, as a field (`{"app_key": "..."}`) and in text
(`APP_KEY=...`, `app_key: ...`):

- app, application, consumer, client, server, service, service role, account,
  admin, auth, session, cookie, integration, webhook, deploy, license,
  subscription, shared, signing, encryption, decryption, master, HMAC and JWT
  keys, `SECRET_KEY_BASE`, and the storage key of Azure and the routing key of
  PagerDuty with the vendor in the name;
- `api.key=...`, `private-key: ...` and `api_keys=...` in text.

Names that hold data stay readable: `primary_key`, `sort_key`, `partition_key`,
`foreign_key`, `cache_key`, `idempotency_key`, `public_key`, `storage_key`,
`routing_key` and a bare `key`.

### Fixed

- JSON text stays JSON when a number in it is masked. `{"pan":4111111111111111}`
  became `{"pan":**** **** **** 1111}`, which no parser reads; now it is
  `{"pan":"**** **** **** 1111"}`. It works for whole documents, for each line of
  a JSON log and for JSON inside a JSON string.
- `{"password":12345678}` lost its closing bracket, and so did
  `{"token":null}`, where nothing is secret. The first is now
  `{"password":"***"}`, and `null`, `true` and `false` stay as they are.

All six engines behave the same: 28 new conformance cases, 327 in all. Findings
are identical to 1.18.0 on the 5,596 Gretel texts, so F1 is unchanged.

A vault still puts a placeholder in place of a number without quotes, so
`restore` gives back the same text.

## 1.18.0 (2026-12-26)

### LangChain agents, in Python and JavaScript

One middleware for `create_agent` (Python, LangChain 1.0 or later) and
`createAgent` (JavaScript, 1.2.29 or later). The model sees placeholders in the
system prompt, the messages and the tool results. Tools run with the real
arguments, and the agent state, structured output and message stream hold the
real values, also when a placeholder is split across chunks. It covers every
detector, secrets and API keys included.

```python
from flare_redact.langchain import FlareRedactMiddleware  # pip install "flare-redact[langchain]"
agent = create_agent("openai:gpt-5", tools=[send_email], middleware=[FlareRedactMiddleware(enable=["pii"])])
```

```js
import { flareRedactMiddleware } from 'flare-redact/langchain';
const agent = createAgent({ model, tools, middleware: [flareRedactMiddleware({ enable: ['pii'] })] });
```

The [guide](docs/guide.md#langchain-agents) lists what it does not cover.

### Leak fixed: a secret repeated without its context

`my password: hunter2xyz` was hidden, but a later `I set it to hunter2xyz` in
the same conversation went to the model in the clear, because only the first one
looks like a password. A vault now also hides a value it holds where no detector
recognises it, in the same call and in later ones. This covers `createVault`,
sessions, the gateway, `wrapOpenAI`, `wrapAnthropic` and the AI SDK middleware,
and the vaults of the Python, Go, Rust, Java and .NET engines. If you send
conversations to a model through any of these, update. Exact matches are
covered, of 8 characters or more, or of 6 or 7 that are not all letters. The
[guide](docs/guide.md#reversible-redaction) lists the limits and
[section 11 of the spec](spec/SPEC.md#11-vaults-and-reversible-redaction) has the
exact rule.
`createAgentFlow` keeps its own mappings per source and does not do this yet.

### Fixed

- Redacting text twice with one vault no longer hides the placeholder itself,
  which made one `restore` give back a placeholder instead of the value. The
  placeholders in a captured value stay, and only the text around them is hidden.
- `wrapOpenAI` also redacts `safety_identifier`. The Python `wrap_openai` now
  redacts `user`, `safety_identifier` and `metadata`, and `wrap_anthropic`
  redacts `metadata`, as the JavaScript wrappers do.
- Python: threads can share a `Vault`. Two calls at the same time could give two
  values one placeholder.

## 1.17.1 (2026-12-26)

### Nano (XNO) wallet addresses

`enable: ['crypto']` now also finds Nano addresses, next to Bitcoin and
Ethereum: `pay nano_3t6k...ohr3 now` becomes `pay nano_3*** now`. The older
`xrb_` prefix is covered too. The detector is `nano_address`; like the other two
it is off by default, so nothing changes unless you enable `crypto`. All six
engines have it, which makes 157 detectors. Contributed by dhyabi2.

### Build

- The Rust crate is clean under clippy in Rust 1.101.
- CI runs the macOS suite on the Intel image, because arm64 runners often never
  started and held releases back.

## 1.17.0 (2026-12-22)

### OpenTelemetry: `flare-redact/otel`

`RedactingSpanProcessor` and `RedactingLogRecordProcessor` wrap the processor
that feeds your exporter. Span attributes, event attributes (exceptions
included), link attributes, the status message, log bodies and log attributes
are redacted on a copy before export; ids, times, resource, token counts and
other processors registered beside it see the original. Attributes are redacted
as one object, so `db.password` and `http.request.header.authorization` are
masked by key name. `attributeKeys` limits attribute redaction to exact keys,
`prefix*` or a RegExp. No `@opentelemetry` dependency; checked against the real
sdk-trace-base 2.x and sdk-logs 0.2xx and 3.x, including the OTLP serializer.

```js
import { RedactingSpanProcessor } from 'flare-redact/otel';
new BasicTracerProvider({ spanProcessors: [new RedactingSpanProcessor(new BatchSpanProcessor(exporter))] });
```

### Leaks fixed

- **winston and Python `logging` extras by key name.** `winstonRedact()` scanned
  each field's value on its own, so `logger.info('login', { password: 'hunter2' })`
  kept `hunter2`. The fields are now redacted as one object and key-name rules
  apply; `paths` with `remove: true` drops a field. Python's `RedactingFilter`
  does the same for `extra=` fields.
- **Assignments inside JSON text.** `"{\"password\":\"hunter2\"}"` (JSON held in
  a string, as in tool arguments and log lines) is now caught, in every mode and
  in vaults.
- **Invisible characters.** Matching already ignored five zero-width
  characters. It now ignores every format character (General_Category Cf: soft
  hyphen, bidi marks, invisible operators, tag characters) plus U+034F and
  U+180E, in all six engines, so `ghp_` + `\u00ad` + rest is still a GitHub token.
- **Gateway bodies.** A JSON body sent as `text/plain` or with no content type
  went upstream unredacted; it is now redacted by content. Multipart text parts
  are redacted (media parts pass byte for byte). gzip, deflate, br and zstd
  request bodies are decoded (capped at `maxBodyBytes`) instead of passing
  through unread.
- **`redactStream` value on the next line.** `password:` at the end of one line
  and the value on the next was missed by the stream and caught by `redact()`.
  The stream now holds such a line (up to 8 lines) and matches `redact()`.

### Faster and safer on hostile input

- The email pattern was quadratic on long runs of local-part characters: 40 KB
  took 17.6 s in JavaScript and 19.6 s in Python. It is now bounded by the RFC
  limits (64 and 253) and takes 53 ms.
- `vault.restore()` built one regular expression from every placeholder: 28 s
  for the first restore at 5,000 entries. It now looks placeholders up in a
  sorted index: 4 ms. Streaming restore uses the same index.
- Input nested more than 500 levels deep throws `RedactionLimitError` instead of
  overflowing the stack (`redact`, `scan`, `paths`). Arrays used to work to about
  5,000 levels and now stop at 500. The gateway answers 413 `ERR_JSON_TOO_DEEP`
  past 512 levels.

### Gateway and LLM streams

- A body redaction did not change is forwarded as its original bytes; when
  something was redacted, numbers keep their source text, so ids above 2^53
  are not rounded. Responses with nothing to restore keep their bytes too.
- SSE: a `ping` no longer flushes held text early, Gemini `parts[].text` streams
  are restored, CR-only line endings work, and NDJSON responses
  (`application/x-ndjson`) are restored line by line.
- `wrapAnthropic` flushes held text before `content_block_stop`, so the last
  characters of a block are no longer delivered after it closes.
- `FLARE_GATEWAY_MODE` sets the gateway mode. The old `FLARE_REDACT_MODE` still
  works, but only when it holds a replacement mode, so an app's own
  `FLARE_REDACT_MODE=shadow` no longer breaks the gateway it starts.

### Smaller fixes

- Types: `wrapOpenAI` and `wrapAnthropic` accept the real OpenAI and Anthropic
  clients under `--strict` (1.16 gave 4 type errors).
- `winstonFormat(winston)` returns a ready format: `format.combine(winstonFormat(winston), format.json())`.
- CLI: `-o, --output <file>`; a closed pipe (`| head`) exits 0 instead of
  throwing EPIPE.
- `shadow` mode counted a finding twice when `console.table` called
  `console.log`.
- A match no longer starts with the letter of a backslash escape: in
  `"line\nada@example.com"` the email is `ada@example.com`, not `nada@...`, in
  all six engines (SPEC section 3.1).
- Python `{{L}}` left in number characters (`½`, `Ⅻ`) that JavaScript's `\p{L}`
  does not count as letters, so `person_name` matched more in Python.
- SPEC states the differences a cross-engine fuzz of about 34,000 cases found:
  pseudonyms after an astral character, JavaScript's ordering of integer-like
  keys, numbers above 2^53, and empty strings in Go and Rust typed options.

### Easier to find

README FAQ for Python, Presidio, coding agents and OpenTelemetry; `llms.txt`
says when to use the library and covers Python, the gateway and OTel;
`context7.json`; site metadata lists every language; SECURITY.md lists the
published advisories with their fixed versions.

Tests: JavaScript 895, Python 167, Go, Rust, Fluent Bit, Java and .NET 324 all
pass; 277 conformance expectations.

## 1.16.1 (2026-12-22)

### Placeholders keep the key name, and JSON stays JSON (all engines)

The `label`, `hash`, `pseudonym` and `surrogate` modes and vault placeholders
replaced the whole match of four detectors whose match carries context, key
name included:

| Input | 1.16.0 | 1.16.1 |
|---|---|---|
| `DB_PASSWORD=hunter2` (label) | `DB_[REDACTED:generic_assignment]` | `DB_PASSWORD=[REDACTED:generic_assignment]` |
| `{"api_key":"k"}` (vault) | `{"[FR_GENERIC_ASSIGNMENT_…]}`, broken JSON | `{"api_key":"[FR_GENERIC_ASSIGNMENT_…]"}` |
| `postgres://admin:pw@db` (label) | `[REDACTED:url_credentials]db` | `postgres://admin:[REDACTED:url_credentials]@db` |

For an agent this mattered: reading `.env` through the gateway, Claude Code saw
`GITHUB_[FR_…]`, could not tell which variable held what, and refused to use the
placeholder. Now it sees `GITHUB_TOKEN=[FR_…]`, writes the placeholder into a
file, and the gateway puts the real token there.

`generic_assignment`, `cookie_header`, `authorization_scheme` and
`url_credentials` now mark their mask `"context": true` in the pack (SPEC
section 7): the text the mask keeps around the secret stays, and only the secret
is replaced or stored in the vault. Findings and the default `mask` mode are
unchanged (identical on all 5,596 Gretel texts), so F1 is unchanged. A hash of
such a value is now the hash of the secret alone. Six new conformance cases;
JS, Python, Go, Rust, Java and .NET pass them all.

## 1.16.0 (2026-12-22)

### Placeholders that keep the prompt cache working

A chat app or coding agent sends the whole conversation again on every call.
The gateway, `wrapOpenAI`, `wrapAnthropic` and `flareRedactMiddleware` made a
fresh vault, and so fresh random placeholders, for each call. The resent
prefix changed every time and the provider's prompt cache missed on every turn:
a three-turn Claude Code task cost $0.50 through the 1.15.2 gateway against
$0.21 with no gateway at all. Through 1.16.0 it cost $0.19.

- **Keyed placeholders.** `createVault({ placeholderKey })` (Python:
  `Vault(placeholder_key=...)`) mints `[FR_EMAIL_<24 hex>]` from an HMAC of
  the value instead of random bytes, so every vault with the same key gives a
  value the same placeholder. Each vault still restores only the values it
  redacted. SPEC section 11 defines it, with a test vector both engines pass.
- **The gateway** derives a key per caller from a secret and the credential
  header (`Authorization`, `x-api-key`, `api-key`, `x-goog-api-key`), so two
  callers never share placeholders. The secret is drawn at start; set
  `placeholders.key` or `FLARE_GATEWAY_PLACEHOLDER_KEY` to keep it across
  restarts and replicas, or `FLARE_GATEWAY_STABLE_PLACEHOLDERS=false` for the
  old behaviour.
- **`wrapOpenAI`, `wrapAnthropic`, `flareRedactMiddleware`** and the Python
  `wrap_openai` / `wrap_anthropic` draw one key per wrapped client. Pass
  `stablePlaceholders: false` (`stable_placeholders=False`) for fresh
  placeholders per call, or your own `placeholderKey` to share them across
  processes.

The trade-off: the provider can tell that two calls from one caller mention
the same value, though not which value. Within one call that was already true.

### Docs

- README: running Claude Code or Codex through the gateway.

## 1.15.2 (2026-12-14)

### Faster scanning, same results (JavaScript)

Every string was run against every detector's pattern, about a hundred regex
calls even for `POST` or `pro`. The scan now skips a pattern when the string
cannot hold a match, worked out once per pattern from the pattern itself:

- **Length:** the shortest text the pattern can match. A three-letter value
  skips almost every detector.
- **Characters:** a set of characters every match needs one of. `[:=]` for an
  assignment, `@` for an email.
- **Pairs:** two characters side by side that every match needs, such as
  `p_` in a GitHub token. Prose has every letter, but rarely the pair, so a
  log message now runs 5 to 8 patterns instead of about 40.

A detector is only skipped when no match is possible, so findings and output
are the same as 1.15.1. Both versions were run on the conformance cases, all
5,596 Gretel PII documents, the secrets corpus as lines and as objects, and
40,000 slices of them, under ten policies (defaults, `logs`, `llm`, `gdpr`,
`strict`, label and hash modes, `only`, entities, a confidence floor), through
compiled policies and one-off calls: 918,608 comparisons, no difference. The
72 hostile inputs in `bench/adversarial-runtime.mjs` give the same findings in
the same time. Every built-in pattern, and 8,000 random patterns on 64,000
random strings, are tested against their own bounds.

Two costs are kept out of the way:

- **One-off calls** such as `redact(text, { preset: 'llm' })` get the same
  detector list back for the same options, so they reuse its scan plan
  instead of building one per call. Lists with your own detectors, custom
  detectors or `terms` are not kept.
- **Cold start:** the bounds are worked out when a plan reaches its 16th
  string. A process that redacts a few strings tests every pattern, as
  before, and its first call takes as long as in 1.15.1.

Also faster: plain objects skip the class checks in the object walk, and the
answer for a key name is remembered (bounded at 4,096 keys).

| Workload | 1.15.1 | 1.15.2 |
|---|---|---|
| The log record from `bench/object-redactors.mjs`, compiled policy | 48.5 µs | 15.7 µs |
| The same record, `redact(record)` each time | 62.1 µs | 16.7 µs |
| 400 Gretel PII documents, defaults | 31.2 ms | 17.2 ms |
| 400 Gretel PII documents, `logs` | 33.3 ms | 19.1 ms |
| 400 Gretel PII documents, `llm` | 183.5 ms | 153.8 ms |
| First `redact()` in a fresh process | 5 to 6.5 ms | 5 to 7 ms |

Node 22.23 on an Apple A18 Pro; old and new run in turn in one process, each
figure the fastest of 15 rounds. The `llm` preset gains less: most of its
time goes to entity recognition, which this release does not change.

### Fixed: a scan started from a detector callback (JavaScript)

A custom detector whose `validate` function called
`redact` or `scan` with the same policy reset the position of the outer scan
in the shared pattern. The outer scan then found the same match again until
it hit `maxFindings`. The scan now keeps its own position.

The browser bundles grow by about 4 KB gzipped for the pattern analysis:
`flare-redact/lite` is now about 41 KB and the full build about 70 KB.

Other engines are unchanged; their version moves to 1.15.2 with the pack.

## 1.15.1 (2026-12-08)

### Fixed: percent-encoded secrets in URLs (all six engines)

A connection string or a private key passed in a URL query string is
percent-encoded, and the detectors only knew the plain form. On the synthetic
secrets corpus, all ten misses were of this kind; recall is now 100%, still
with no false positives.

- **`url_credentials`** also finds `postgres%3A%2F%2Fapp%3Apw%40db`, in upper
  or lower case hex, and masks only the password:
  `postgres%3A%2F%2Fapp%3A***%40db`, so the URL stays encoded.
- **`private_key`** also finds a PEM block whose spaces are `%20` or `+`
  (`-----BEGIN%20RSA%20PRIVATE%20KEY-----%0A...`).
- **`email`** also finds `bob%40example.com`, the form an address takes in a
  query string (`?email=...`), and masks it as `b***%40***`.
- With `entities` on, a personal or token-carrying URL is still masked whole:
  `private_url` now wins over any number of findings inside it.

## 1.15.0 (2026-12-08)

A second outside audit of 1.14.0 found one real gap in the gateway and a set
of smaller edge cases. All of them are fixed.

### Fixed: the gateway

- **A full session stays full.** `sessions.maxEntries` was checked after the
  request had been redacted, so a refused request (413) still added its values
  to the session's vault, and repeated requests grew it without bound. The
  vault now refuses before it stores anything: a request that would pass the
  limit adds none of its values. `createVault` and `createSession` take the
  same `maxEntries` option and throw a `VaultFullError` (a
  `RedactionLimitError`), and a `redact()` call that fails part way leaves the
  vault as it was.
- **Bad client options are a 400.** An unknown `mode` was quietly treated as
  `mask`, and `mode: "hash"` with no key on the gateway, a path that does not
  parse or a negative limit failed as a 500. The gateway now answers
  `400 ERR_BAD_OPTIONS` with what is wrong, and checks its own `policy` (and
  each route's, merged with it) the same way at startup. A string over
  `limits.maxInputLength` is a `413 ERR_REDACTION_LIMIT`, not a 500.
- **`bearer` works as well as `Bearer`.** The auth scheme is case-insensitive.
- **A malformed id is a 400.** `/v1/sessions/%E0%A4%A` gave a 500; it is now
  `400 ERR_BAD_SESSION_ID` (`ERR_BAD_FLOW_ID` for flows).
- **A streamed event that is too large says so.** Past `limits.maxResponseBytes`
  the stream used to stop with no reason. It now ends with an SSE
  `event: error` whose data has `code: "ERR_RESPONSE_TOO_LARGE"`, after the
  events that had completed.

### Fixed: detectors (all six engines)

- **`Authorization: ApiKey ...` and `Token ...`.** A new `authorization_scheme`
  detector masks the credential after the ApiKey, Api-Key, Key, Token, SSWS,
  SharedKey, Splunk and GenieKey schemes, keeping the scheme.
- **Prose about Bearer and Basic.** `Bearer authentication is used here` and
  `Basic credentials are required` are no longer masked.
- **`password: null`.** A literal `null`, `nil`, `none`, `true`, `false` or
  `undefined` after a sensitive name is left as it is.
- **Short quoted values.** `password: "abc"` was left because a value needed
  four characters. A quoted value of any length is masked now; an unquoted one
  still needs four.
- **Query strings.** `?session_id=...&page=2` masked the whole rest of the
  query. An unquoted value now ends at `&`; a run of one to three characters
  before an `&` is taken as a value with an `&` in it and runs on.

### Fixed: JavaScript

- **`URLSearchParams`** values are decoded before they are scanned
  (`email=a%40b.com`), sensitive names are masked by name, and the order of
  repeated names is kept. `scan` reports each name as its own path.
- **A symbol, a RegExp or a function under a sensitive key** is masked like the
  text it prints as (`Symbol(secret)`, `/secret/`, the function source).
- **`wrapFetch`** with a `/g` host pattern matched only every other request; it
  now matches every time. `URLSearchParams` and `FormData` bodies are redacted
  too; a Blob or stream body is sent as it is, as the docs now say.

### Docs

- Bundle sizes are the real ones: about 37 KB gzipped for `flare-redact/lite`,
  67 KB for the full build.
- The browser section lists every Node-only entry point (`/recording`,
  `/register` and `/gateway` were missing), the national ID sentence says the
  UK NINO is checked by allocation rules (there is no checksum), and
  `cookie_header` and `authorization_scheme` are in the detector tables.
- CONTRIBUTING describes the source layout as it is, and the npm package ships
  `CHANGELOG.md`.

## 1.14.0 (2026-12-04)

### Fixed: secrets that came out in part or in clear

- **OpenAI project keys in free text.** `openai_key` stopped at 64 characters
  after `sk-`, but a project key (`sk-proj-...`) runs to about 164, so a key in
  a log line was matched only in part or not at all. The limit is now 256, in
  all six engines.
- **Quoted values with spaces.** `password = "correct horse battery staple"`
  came out as `password = "*** horse battery staple"`: the assignment detector
  stopped at the first space. A quoted value is now masked up to its closing
  quote, spaces, commas, semicolons and escaped quotes included. An unquoted
  value still ends at whitespace.
- **Every console method.** `wrapConsole` and `flare-redact/register` covered
  `log`, `info`, `warn`, `error` and `debug`, while the README promised every
  `console` call. `trace`, `dir`, `dirxml`, `table`, `assert`, `group`,
  `groupCollapsed` and `timeLog` are redacted too now, in shadow and audit mode
  as well. Timer and counter labels (`time`, `count`) are left as they are,
  since they name the timer.
- **Cookies and session ids in free text.** A new `cookie_header` detector
  masks the value of a `Cookie:` or `Set-Cookie:` header, or of a `cookie`
  field in JSON, whole: every pair in it, not only the ones with a secret
  looking name. `session_id`, `sessionid`, `session-id`, `jsessionid` and
  `phpsessid` assignments (`?session_id=...`) are masked like `password=`.
- **Phrases with spaces in the 24 languages.** The assignment detector and the
  key rule knew `motdepasse` and `كلمةالمرور` but not how people write them:
  `mot de passe`, `mật khẩu`, `كلمة المرور`, `رمز عبور`, `kata sandi`,
  `κωδικός πρόσβασης`, `api key` and 51 more phrases are listed now, with any
  run of spaces or tabs between the words. The tests cover a password
  assignment in each of the 24 languages, in all six engines.
- **OpenAI Responses API, `user` and `metadata`.** `wrapOpenAI` wrapped only
  Chat Completions. `responses.create` is covered now: `input` and
  `instructions` are redacted, the reply is restored, and streamed `*.delta`
  events are restored across chunk boundaries. On both APIs the `user` id and
  the `metadata` are redacted, and `wrapAnthropic` redacts `metadata.user_id`.
- **Getters, Headers and FormData.** An own getter was dropped from the
  redacted copy; it is now read once and its value masked. A `Headers` object
  made the copy throw (`Cannot read private member`); it is now rebuilt with
  `authorization`, `cookie`, `x-api-key` and the like masked by name.
  `FormData` is rebuilt with its strings masked and its files kept, and a
  `Request` or `Response` becomes its method or status, url and masked
  headers. `scan` reports what is inside all of them.

### Fixed

- `redactAsync` awaited a Promise it found in the input and copied a WeakMap
  or WeakSet into an object that then threw. It now runs the same walker as
  `redact`, once to collect the strings for the async provider and once to
  build the copy, so both give the same result and the provider is asked once
  for each distinct string.
- `WeakRef`, `FinalizationRegistry`, `Blob`, streams, `AbortSignal` and the
  other built-ins that keep their state in internal slots are passed through
  instead of copied into objects that throw.
- `redactStream` decodes chunks with a `StringDecoder`, so a multibyte
  character split between two chunks no longer comes out as U+FFFD. A line
  that grows past `maxRecordLength` without a newline now fails closed, as a
  multiline record already did.
- `scan` with `paths` ignored the allowlist: a value at a path that `redact`
  kept was still reported as `sensitive_path`. It is dropped now, as `redact`
  drops it.

### Gateway: limits on what it holds

- `limits.maxResponseBytes` (default 32 MiB, `FLARE_GATEWAY_MAX_RESPONSE_BYTES`)
  caps a response the gateway holds whole to restore it, and a single streamed
  event. An upstream past it gets a 502 `ERR_RESPONSE_TOO_LARGE` instead of
  filling memory. A passthrough stream is not held and not capped.
- `sessions.maxEntries` (default 10,000, `FLARE_GATEWAY_SESSION_MAX_ENTRIES`)
  caps the placeholders one server-side session holds. Past it, redact answers
  413 `ERR_SESSION_FULL` and restore keeps working. `FLARE_GATEWAY_SESSION_MAX`
  sets `sessions.max`.
- `sessions.ttlMs`, `sessions.max`, `limits.maxBodyBytes` and
  `limits.requestTimeoutMs` from a config file are checked now: a string, a
  negative number, a fraction or a timeout longer than a Node timer can hold
  stops the gateway at startup.

### Docs

- The README links and images are absolute, so they work on npmjs.com, where
  `docs/guide.md`, `CHANGELOG.md` and `CONTRIBUTING.md` are not shipped.
- The install notes no longer say that PyPI and crates.io releases are still
  to come, and `MIGRATION.md` recommends `^1.14.0`.
- The pack has 146 detectors and the conformance corpus 13 new cases (250 in
  all).

## 1.13.1 (2026-11-28)

### Security: values under sensitive keys were kept when they were not strings (GHSA-3w4p-rh85-rprm)

- The key rule masked a value under a sensitive key only when the value was a
  string. A number, an object, an array or binary data under such a key came
  out unchanged unless a detector happened to match something inside it:
  `{ cvv: 123 }`, `{ pin: 1234 }`,
  `{ cookie: { name: 'connect.sid', value: 's%3A...' } }`,
  `{ Authorization: { scheme: 'Bearer', value: '...' } }`,
  `{ password: { algorithm: 'argon2id', hash: '...' } }` and
  `{ password: ['hunter2'] }` were logged in clear.
- Everything under a sensitive key is now masked, at any depth and whatever
  the inner member names are: strings, numbers (as their decimal text), binary
  data (as lowercase hex), UUIDs, and every string or number inside an object,
  array, Map or Set. A value the engine does not open into fields, such as a
  Python dataclass, a Java bean or a .NET class, is masked as the text it
  prints as; a Go struct is masked field by field through its JSON form.
  Booleans, null and dates are kept, so `hasPassword: true` stays readable.
- Each masked value is its own `sensitive_key` finding at its own path
  (`cookie.value`, `password[1][0]`), so `scan`, `isClean` and summaries count
  them.
- All six engines change together, with their integrations: `redact`,
  `redactAsync`, `scan`, compiled policies, vaults and vault path rules, the
  Sentry hooks, the gateway, Go `slog`, .NET `ILogger` and Serilog, Java Log4j2
  and Logback, the Fluent Bit filter, and Python data frames (a number column
  named `cvv` or `pin` is masked, missing values stay missing). FRS-1 section 9
  describes the rule. The conformance corpus has 10 new cases (237 in all),
  including the decimal text of floating point numbers, so hash and vault
  modes give the same result in every language.
- Reported by Vishal Suwalka ([@vsuwalka01](https://github.com/vsuwalka01)).

### Changed output

- A masked number becomes a string: `"***"`, or the hash or placeholder of its
  decimal text. A vault restores it as that text, so `482913` comes back as
  `"482913"`.
- An allowlisted number, byte array or UUID is kept as it was. An allowlisted
  string is still scanned for patterns, as before.
- An object under a sensitive name is masked even when it is not a credential,
  for example a JSON Schema property named `password`. The gateway keeps
  request schemas valid: tool parameters, `response_format` and Gemini
  response schemas are redacted string by string, without the key rule.
  Elsewhere, add the value to `allow` or pass your own `redactKeys`.
- JavaScript: a Map entry with a sensitive string key follows the key rule.
- Sentry typed attributes (`{ value, type, unit }`) keep their type and unit;
  the type becomes `string` when a number was masked.
- New helpers for integrations that see one field at a time: .NET
  `Policy.IsSensitiveKey(key)` and Python `Policy.is_sensitive_key(key)`.

## 1.13.0 (2026-11-28)

### Changed: sensitive key names are matched by how they end

The key rule used to know a list of exact names, so `db_password`,
`accessToken`, `apiSecret`, `SENTRY_DSN` or `aws_secret_access_key` were only
masked when their value also looked like a secret. A key now counts when it
ends in a credential word (`password`, `secret`, `token`, `api_key`,
`private_key`, `session_id`, `connection_string`, `seed_phrase`, ...) in snake,
camel, kebab or upper case, or is one of a few short words on its own (`pin`,
`otp`, `cvv`, `ssn`, `dsn`, `jwt`, `auth`, ...). The 24-language keywords apply
as before.

Look-alikes stay readable: `max_tokens`, `input_tokens`, `nextPageToken`,
`continuationToken`, `author`, `publicKey`, `secret_name`, `token_type`,
`passport`, `SSH_AUTH_SOCK`, `AccessKeyId`. All six engines use the same two
patterns (`spec/SPEC.md` §9), and the conformance corpus has new cases for
compound names, look-alikes and a `process.env` dump (227 cases).

This is a change in output: values under such keys are now masked whole. Check
a name with `isSensitiveKeyName(key)`. To keep a value readable, add it to
`allow`; to use your own key rule, pass a RegExp as `redactKeys`.

FlareFlow follows the same rule: a value under such a key is protected whole
as `sensitive_key`. A capability for a `connectionString` argument that names
only `url_credentials` now denies the call (it fails closed, nothing leaks);
add `sensitive_key` to its `detectors`, as the examples and guides now do.

### Added: path rules (JavaScript)

`redact(obj, { paths: [...] })` masks the values at those paths whole, objects
included, using the syntax of fast-redact and pino's `redact` option:
`user.password`, `users.*.address`, `items[*].card`, `headers["x-api-key"]`,
plus `**` for any depth (`**.email`). `remove: true` deletes them instead.
Path values honour `mask`, `mode` and vaults (`[SENSITIVE_PATH_1]` restores),
`scan` reports them as `sensitive_path`, and detectors and key names still run
everywhere else. The input is never changed, frozen objects included; a bad
path throws `ERR_INVALID_PATH`. The other five engines do not take paths.

### Added: CommonJS and a lite entry point

- `require('flare-redact')` and every library subpath work from CommonJS,
  with their own type declarations. Jest and older bundlers need no ESM setup.
  The CLI and the gateway stay ESM.
- `flare-redact/lite` is the same API without free-text entity recognition:
  about 34 KB gzipped instead of 63 KB for browsers and edge functions. Every
  secret detector and the email, card, phone and ID detectors are in it.
  `entities: true` throws `ERR_ENTITIES_UNAVAILABLE` there, and the `llm` and
  `gdpr` presets run without entities.
- New exports: `CORE_DETECTORS`, `isSensitiveKeyName`, `SENSITIVE_KEY_RE`,
  `NON_SECRET_TOKEN_KEY_RE`.

### Added: 25 detectors, in all six engines

`slack_app_token`, `twitter_bearer_token`, `meta_access_token`,
`mapbox_secret_token`, `contentful_token`, `hubspot_token`, `sonarqube_token`,
`buildkite_token`, `plaid_token`, `braintree_token`, `shippo_token`,
`langfuse_key`, `posthog_personal_key`, `neon_api_key`, `typeform_token`,
`readme_key`, `prefect_key`, `fcm_server_key`, `azure_ad_client_secret`,
`firecrawl_key`, `e2b_key`, `clickup_token`, `flutterwave_key`,
`duffel_token`, `frameio_token`. All are on by default and critical. Formats
were cross-checked against gitleaks (MIT) rules. Each one is found in every
engine's conformance run, and near misses (short tokens, public keys such as
Mapbox `pk.`, PostHog `phc_` and Langfuse `pk-lf-`) must stay readable.
`openai_key` no longer claims Langfuse `sk-lf-` keys. The shared pack has 145
detectors.

### Faster, smaller

- Redacting a nested log record takes about a third less time than 1.12.1
  (60 to 40 µs on the benchmark record), with the 25 new detectors included:
  objects are copied with plain assignment where that is safe, and each
  detector list compiles its scan plan once.
- The npm package is 1.34 MB unpacked instead of 1.60 MB, with the CommonJS
  build added. Source maps are gone, and the guide, the spec text, the
  conformance corpus, Docker files and benchmarks are no longer in the
  package; they stay in the repository. `spec/detectors.json` and its schema
  still ship.

### Docs

- [Switching from fast-redact, pino redact, redact-secrets or
  deep-redact](https://flare-collection.github.io/flare-redact/guides/migrate-to-flare-redact/):
  option mapping and tested before and after output for each library.
- `bench/object-redactors.mjs` measures speed and coverage next to
  fast-redact, @pinojs/redact, deep-redact and veilit on one record with nine
  planted secrets. fast-redact is about 30 times faster at masking the paths
  you list; flare-redact catches all nine, including the four inside strings.
- [Why log redaction misses errors and objects](https://flare-collection.github.io/flare-redact/guides/why-log-redaction-misses-errors/),
  field notes on the leaks fixed in 1.12.1.

## 1.12.1 (2026-11-26)

### Fixed: logging integrations redact every value they are given

Loggers turn some values into text after the integration has redacted what
it was given: pino builds the message itself, `%s` calls `toString()`, and the
Go, Python, .NET and Java engines pass objects they do not walk through
unchanged. That text was printed unredacted. Each integration now redacts the
text that will actually be printed.

- **pino** (`flare-redact/pino`): pino never passes the message to
  `formatters.log`, so `log.info('dsn %s', dsn)`, a message string and
  `log.error(err)` were written unredacted. `pinoRedact()` now adds
  `hooks.logMethod` (message, printf arguments, an Error passed first) and
  `formatters.bindings`. pino also skips that formatter for `child()`
  bindings, so a child logger whose bindings hold something sensitive has its
  whole line redacted in `hooks.streamWrite` (in pino versions that have
  that hook); other loggers pay nothing for this. Spread the returned object into your options
  as before.
- **winston** (`flare-redact/winston`): placed before `format.splat()` or
  `format.errors()`, the transform missed the splat arguments and an Error's
  message and stack. Both are redacted now, in any order.
- **console** (`wrapConsole()`, `--import flare-redact/register`): an object
  with its own `toString()` printed through `%s` is turned into text first.
- **Go slog** (`NewSlogHandler`): an `error`, a struct, a `*url.URL` or a
  typed slice such as `[]map[string]any` reached the inner handler as it was,
  so `slog.Error("db down", "err", err)` could print a database password.
  Errors, Stringers, TextMarshalers and byte slices are redacted as their
  text, and the key rule applies to them (`"password", err` is masked whole).
  Structs, typed slices and typed maps are redacted as their JSON, so a
  `Password` field is masked whole and large integers stay exact. With
  `slog.TextHandler` such a struct now prints as a map of its JSON fields.
- **Python** (`RedactingFilter`): an argument the engine does not walk (a
  dataclass, an exception, bytes, an object with its own `__str__`) makes the
  filter render the message first and redact that text. When every argument
  is a string, number, dict or list, the template and arguments stay separate
  as before. Tracebacks still need `RedactingFormatter`, which `install()`
  adds.
- **.NET** (`FlareRedact.Extensions.Logging`, `FlareRedact.Serilog`): a
  `Uri`, a class with its own `ToString` or a struct passed as a structured
  value or a scope is redacted as its text. Numbers, dates, ids, booleans and
  byte arrays keep their type.
- **Java** (`<FlareRedact/>` rewrite policy for Log4j2): object values in a
  `MapMessage` are redacted as their text. The Logback and Log4j2 pattern
  converters already redacted the formatted text.
- The Rust engine and the Fluent Bit filter only see JSON and msgpack values,
  so they were not affected.

Each fix has a test that fails on 1.12.0. The pino one runs against real pino
in the `express-pino` example. Maven Central and NuGet packages for Java and
.NET are not published yet; the guide now says how to build them from source
until they are.

## 1.12.0 (2026-11-25)

### Added: Java and .NET engines

- `sdk/java`: a Java 11+ engine with no dependencies, published to Maven
  Central as `io.github.flare-collection:flare-redact`. Kotlin, Scala and
  other JVM languages use the same jar.
- `flare-redact-logback` adds a `%redact(...)` pattern converter and an
  encoder that wraps any other encoder, JSON ones included.
  `flare-redact-log4j2` adds a `%redact{...}` pattern converter and a
  `<FlareRedact/>` rewrite policy that redacts messages (a `MapMessage` field
  by field) and context data before any appender sees the event.
- `sdk/dotnet`: an engine for `netstandard2.0` and `net8.0` with no
  dependencies, published to NuGet as `FlareRedact`. On .NET 8 the detector
  patterns compile to IL, and `JsonNode` and `JsonElement` come back as the
  same kind.
- `FlareRedact.Extensions.Logging` adds `AddFlareRedact()`, which wraps every
  logger provider so each one receives the redacted message, redacted
  structured values, the template with its literal text redacted, redacted
  scopes and a redacted exception. `FlareRedact.Serilog` adds a wrapping sink
  and an enricher.
- Both engines run the whole conformance corpus, read the same JSON options
  and packs as the other engines, and cover policies, vaults with streaming
  restore (JSON-aware for tool-call arguments), all five replacement modes,
  terms and custom packs. Case-insensitive matching uses a bundled Unicode 17
  case table, so results do not change with the JVM or .NET version. Logging
  never throws because of redaction: text over a limit is written as a fixed
  notice, never as the original.
- CI tests Java 11, 17 and 21 and .NET 8 and 10 (plus the `netstandard2.0`
  build), and publishes to Maven Central and NuGet when the version changes.

### Fixed: the engines agree in more places

From a full audit of all the engines. Each item has a conformance case or a
test.

- Keywords match under Unicode case folding with i, I, İ and ı as one letter,
  so `ŞİFRE:`, `MƏXFİ=`, `şıfre:` and identifiers upper-cased under a Turkish
  locale (`APİ_KEY=`) are caught, and so are `PAſſWORD=`, the Kelvin sign and
  Greek final sigma (`ΚΩΔΙΚΌΣ:`).
- Sensitive key names are compared in one normalised form everywhere,
  including the names passed in `redactKeys`, so `GİZLİ`, `ŞİFRE` and
  `ΚΩΔΙΚΌΣ` keys are masked whole. Keys themselves are never rewritten.
- A detector's prefilter follows the pattern's own case rules, so it can no
  longer skip a detector that would have matched (`aws_ſecret_access_key`).
- The assignment mask stops at the first separator, so `secret=key:value:more`
  becomes `secret=***` instead of keeping part of the value.
- SWIFT/BIC codes need a real country code in letters five and six, so
  `PASSWORD`, `REDACTED` and `QWERTY12345` are no longer read as bank codes.
- Terms: a combining mark counts as part of a word (`राज` no longer matches
  inside `राजा`), longer terms win by characters with ties kept in your
  order, the replacement comes from the term that matched, a failed boundary
  moves the search on by one character, and dotted i folds as in keywords.
- Context windows and the confidence model's windows are measured the same
  way in every engine, and the model's context words use ASCII boundaries and
  ASCII case folding.
- A bare `.` in a custom pack now means the same in Python, Go and Rust as in
  JavaScript: it no longer matches `\r`, U+2028 or U+2029.
- The JavaScript `entropy` pack validator counts code points in its total as
  well as in each symbol's count, as the other engines do. An emoji had been
  counted twice.

## 1.11.0 (2026-11-23)

### Added: clean test recordings and snapshots

- `flare-redact/recording`: `redactHar()`, `redactHarEntry()` and
  `pollyBeforePersist()` clean recorded HTTP traffic. Credential headers are
  recognised with or without an `x-` prefix (`X-Api-Key`, `Set-Cookie`,
  `Proxy-Authorization`, `X-Amz-Security-Token`), cookies are always masked,
  query strings and form bodies are masked one field at a time, and JSON,
  form and base64 text bodies keep their field names. A body that needs no
  change keeps its exact bytes; `Content-Length` and `size` follow a change.
- `flare-redact --har` and `python -m flare_redact --har` clean a HAR file from
  the command line, with the same output from both engines.
- Python: `flare_redact.recording.vcr_config()` for vcrpy and
  pytest-recording. Requests are masked the same way when recorded and when
  matched, so playback keeps working; gzip bodies are stored decompressed so
  they can be cleaned.
- `flare-redact/snapshot`: a Vitest and Jest snapshot serializer that masks
  only values that need it and keeps the usual snapshot format.

### Added: pandas, Polars and DuckDB

- Python `flare_redact.frames`: `redact_frame()` and `redact_series()` clean
  the text columns of a pandas or Polars data frame (Polars lazy frames too),
  and `scan_frame()` counts findings per column and detector without
  including any value.
- `frames.register()` adds a `.flare` namespace to pandas `DataFrame` and
  `Series` and to Polars `DataFrame`, `LazyFrame`, `Series` and `Expr`, so
  `pl.col("note").flare.redact()` works inside a query.
- `frames.register_duckdb(con)` adds the SQL functions `redact(text)`,
  `redact_field(name, value)` and `redact_is_clean(text)`.
- A column name counts as a field name, so a `password` column is masked
  whole. Each distinct value is redacted once. None of the three libraries
  becomes a dependency.

### Added: session replay masking

- `flare-redact/replay`: `replayMaskFn()` for rrweb's `maskTextFn` and
  `maskInputFn` and Sentry Session Replay's `maskFn`, and `rrwebMasking()` for
  rrweb `record()` and PostHog `session_recording`. Sensitive text is masked
  and the rest of the replay stays readable.
- Masked characters become `*` with spaces kept, so the replay layout does not
  shift. Password, one-time code and card fields, and fields named like a
  credential, are masked whole. Browser-safe, with no Node built-ins.

### Added: a Fluent Bit WASM filter

- `sdk/fluent-bit`: the Rust engine as a Fluent Bit WASM filter, so logs are
  redacted on the node before they are shipped. `Function_Name` picks a
  policy (`flare_redact`, `flare_redact_pii`, `flare_redact_label`), and an
  optional `flare-redact.json` takes the usual options.
- It fails closed: an invalid config, or a record that cannot be redacted,
  gives `{"flare_redact_error": "..."}` instead of the original record.
- CI runs the filter in the official Fluent Bit 5.2.0 image, and each release
  gets `flare-redact-fluent-bit.wasm` with its SHA-256.

### Added: shadow mode

- `FLARE_REDACT_MODE=shadow` with `--import flare-redact/register` leaves the
  console output alone and reports what would have been redacted, by detector
  and field, on stderr at exit (and every `FLARE_REDACT_REPORT_EVERY`
  seconds). `audit` redacts and reports. An unknown mode stops startup.
- `flare-redact/audit`: `createAudit()` counts findings by detector, risk,
  source and field path, never keeping a matched value, and can feed an
  OpenTelemetry meter (`flare_redact.findings`, `flare_redact.scanned`).
  `shadowConsole()` counts console output.
- Python: `flare_redact.audit.Audit` with the same counts and counter names,
  and `AuditFilter` for `logging`.

### Added: database query logs

- `flare-redact/db`: `redactQuery(sql, params)` matches each placeholder and
  literal to its column (`col = ?`, `col IN (...)`, qualified names, `INSERT`
  rows), so a value bound to `password`, `token` or `api_key` is masked by
  name, and checks everything else with the usual detectors.
- Hooks for Prisma (`$on('query')`), Drizzle (`logger`), TypeORM (wraps any
  logger), Knex (`on('query')`) and Sequelize (`logging`, with or without
  `logQueryParameters`).

## 1.10.4 (2026-11-22)

### Security: password-only connection strings were not redacted (GHSA-h8xg-cv97-3pfp)

- `url_credentials` required a username before `:password@`, so a URL with an
  empty username, the usual form for Redis and Valkey and also used by
  RabbitMQ, Postgres and others, passed through in clear text:
  `redis://:SuperSecret123@localhost:6379` now becomes `redis://:***@localhost:6379`.
  Hosts that look like a domain were sometimes caught by the email detector,
  but `localhost`, IP addresses and service names leaked in full.
- In the JavaScript engine a password containing a colon was only partly
  masked: `postgres://user:pa:ss@db` became `postgres://user:pa:***@db`. The
  whole password is masked now, as the Python, Go and Rust engines already did.
- The JavaScript, Python, Go and Rust engines change together, and the
  conformance corpus has both cases. Reported by Pranshu Raghav
  ([@Zureno](https://github.com/Zureno)).

## 1.10.3 (2026-11-20)

### Fixed: an error keeps its cause

- Redacting an error dropped its `cause` and an `AggregateError`'s `errors`,
  because both are non-enumerable. A failed `fetch` logged through
  `--import flare-redact/register` showed only `TypeError: fetch failed`, without
  the `ECONNREFUSED` underneath. Both are now kept, redacted and still
  non-enumerable; `scan()` reports findings inside them (`cause.message`), and
  FlareFlow checks a placeholder inside a cause before restoring it.
- Python keeps an exception's `__cause__` and `__context__` the same way.

## 1.10.2 (2026-11-20)

### Fixed: a value redacted from JSON text comes back escaped once

- Since 1.10.0 an original restored into JSON text is JSON-escaped. When the
  redacted input was itself JSON text and the captured value held an escape,
  such as `p\"ss` in `{"url":"https://user:p\"ss@db.example.com/x"}`, the
  vault stored the escaped form and the restore escaped it a second time, so a
  round trip added a backslash (#34).
- A vault now stores a value captured from a string that is a JSON document in
  decoded form, when it is valid JSON string content. Restored into JSON it is
  escaped exactly once; restored into other text it reads as the value itself.
  Anything else is still stored as captured, so restored JSON stays valid.
- FlareFlow applies the same rule when it mints a placeholder. A `mask`
  function now also receives `text`, the whole string the match was found in.
- The JavaScript, Python, Go and Rust engines change together; FRS-1 section 11
  describes the rule and three new conformance cases cover it.

## 1.10.1 (2026-11-19)

### Fixed: the IPv6 detector

- Times of day such as `12:30:45` are no longer masked as IPv6 addresses. The
  old pattern accepted any three to eight colon-separated hex groups, so clock
  times in logs and FIX messages were redacted when `ipv6` was enabled (it is
  part of the `gdpr` and `strict` presets).
- A compressed address is now masked whole. `2001:db8::8a2e:370:7334` used to
  come out as `2001:db8::[REDACTED IPv6]`, leaving the network prefix visible.
  The pattern now knows every `::` form, `fe80::1`, `::1`, a trailing `::` and
  an embedded IPv4 address (`::ffff:192.168.1.10`, `64:ff9b::192.0.2.33`).
- MAC addresses and code such as `dead::beef` or `Foo::abc` are not matched.
- The JavaScript, Python, Go and Rust engines change together; new conformance
  cases cover compressed addresses, clock times and letter-only matches.

## 1.10.0 (2026-11-18)

### Security: restored values keep the structure of JSON (GHSA-4c5j-9f3p-p7mh)

- An original put back into a string that is JSON is now JSON-escaped: tool-call
  `arguments`, Anthropic `partial_json`, JSON-mode output, and any string that
  is a JSON object or array passed to `vault.restore()` or `restore()`. Before,
  a value containing `"` broke the JSON, and a value containing `","key":` could
  add a field to tool-call arguments or replace an earlier one, since JSON
  parsers keep the last duplicate key. Text that is not JSON is restored exactly
  as before.
- Covered: `wrapOpenAI` and `wrapAnthropic` (buffered and streamed), the tool
  boundaries, `authorizeForSink`, the CLI's `--restore`, and the gateway. The
  gateway now restores streamed responses event by event and field by field, so
  a placeholder split across two events is put back and tool arguments that are
  JSON inside a JSON event are escaped at both levels. `response.streamEscape:
  'none'` keeps the old byte-level behaviour.
- OpenAI `json_object`/`json_schema` and Anthropic `output_config.format`
  requests have their streamed text restored escaped too.
- The Python, Go and Rust engines follow the same rule, described in FRS-1
  section 11 and checked by new conformance cases. Python's `wrap_openai` and
  `wrap_anthropic` now restore streamed tool arguments (they were left as
  placeholders) and no longer drop text held back at the end of a field. Go and
  Rust add a JSON stream restorer (`StreamJSON`, `stream_json`) for callers that
  restore tool arguments themselves.
- Known limits: JSON carried as a string inside tool arguments gets one level of
  escaping, and the deprecated streaming `function_call` is not restored.

### Security: url_credentials in linear time (GHSA-x2x8-c4pf-r947)

- The URL scheme in `url_credentials` is limited to 64 characters. Unbounded, a
  long run of scheme characters such as `a-b.a-b.…` made matching take time
  quadratic in its length: about 7 s for 80 kB through the default `redact()`,
  and the same in the Python engine. 1 MB now takes about 130 ms.
- The scheme may contain `_`, so passwords in SQLAlchemy URLs such as
  `oracle+cx_oracle://scott:tiger@db` and `redshift+redshift_connector://…`
  are masked. They were not masked before.
- Ships in the FRS-1 pack, which moves to version 1.10.0, with new conformance
  cases and a new case in `npm run benchmark:adversarial`.

### Vercel AI SDK

- Add `flare-redact/ai-sdk`. `wrapLanguageModel({ model, middleware:
  flareRedactMiddleware() })` keeps secrets and personal data out of prompts for
  every provider the AI SDK supports (OpenAI, Anthropic, Google, Bedrock,
  Mistral, Groq and the rest). System, user and assistant text, reasoning,
  tool-call inputs and tool results become placeholders before the call; text,
  reasoning, tool calls and structured output are restored after it, streamed or
  not, including placeholders split across chunks. Files and images pass through
  unchanged.
- It takes the same options as `wrapOpenAI`, plus `session` to keep placeholders
  stable across calls, and works with AI SDK 5, 6 and 7 without depending on
  `ai`. `flare-redact init` recognises the `ai` package and prints the line.

### 39 more detectors (90 to 129)

- 25 service tokens, on by default: `aws_bedrock_key`, `langsmith_key`,
  `pinecone_key`, `tavily_key`, `pypi_token`, `rubygems_key`,
  `dockerhub_token`, `jfrog_token`, `google_oauth_secret`,
  `alibaba_access_key`, `heroku_api_key`, `flyio_token`,
  `terraform_cloud_token`, `pulumi_token`, `planetscale_token`,
  `onepassword_token`, `age_secret_key`, `sentry_auth_token`, `grafana_token`,
  `dynatrace_token`, `atlassian_token`, `slack_webhook`, `mailchimp_key`,
  `brevo_key` and `resend_key`.
- `gitlab_token` catches GitLab 17's longer personal access tokens and the
  deploy, runner, trigger, CI job and other GitLab token types.
  `digitalocean_token` catches OAuth (`doo_v1_`) and refresh (`dor_v1_`) tokens.
- 14 national IDs, off by default and reached through `enable` or the `llm`,
  `gdpr` and `strict` presets, each validated by its check digit and, where the
  number carries one, its birth date: `ro_cnp`, `se_personnummer`, `fi_hetu`,
  `no_fodselsnummer`, `be_national_number`, `pt_nif`, `za_id`, `mx_curp`,
  `cl_rut`, `ar_cuit`, `sg_nric`, `il_teudat_zehut`, `gr_amka` and `uk_nino`
  (prefix and suffix rules; it has no check digit). With `za` or `ro` enabled, a
  South African ID or Romanian CNP is masked whole instead of as a card number.
- Every detector ships in all four engines through the FRS-1 pack, with match
  and near-miss tests and hostile-input cases in the adversarial benchmark.

### Where people already look

- Add `.pre-commit-hooks.yaml`: `id: flare-redact` stops a commit for the lines
  it adds, and `id: flare-redact-files` scans whole files for
  `pre-commit run --all-files` and pre-commit.ci. The package now builds in
  `prepack`, so installing it from a git checkout works.
- Add a GitHub Action: `uses: flare-collection/flare-redact@v1` scans the
  checkout, annotates each finding on the pull request, writes a job summary,
  can upload SARIF to code scanning, and never prints a value. Each release
  moves the `v1` tag.
- The Python and Rust engines are published to PyPI and crates.io from this
  release on, and the Go module gets `sdk/go/vX.Y.Z` tags so `go get` sees real
  versions. Both packages now include the licence file.

### Platforms

- CI runs the whole suite on Windows and macOS. `--scan` reports file paths with
  forward slashes on every platform; on Windows they used backslashes, which also
  made SARIF URIs invalid there.
- The Python engine requires 3.9 or newer, the oldest version CI tests.

## 1.9.1 (2026-11-17)

### Documentation

- The README is now a short overview: what it does, a quick start, where it
  plugs in (logs, LLM prompts, Sentry, commits), how it compares with logger
  path redaction, Sentry scrubbing, gitleaks and Presidio, and an FAQ.
- The complete documentation moved, unchanged, to
  [`docs/guide.md`](docs/guide.md), which also ships in the npm package so
  coding assistants reading `node_modules` find it.
- Tests check that every README link lands on a real heading in the guide and
  that every detector count matches the code.

No code changes.

## 1.9.0 (2026-11-14)

### Turn it on without touching the code

- Add `flare-redact/register`. `node --import flare-redact/register app.js` (or
  `NODE_OPTIONS="--import flare-redact/register"`) redacts every
  `console.log`, `info`, `warn`, `error` and `debug` call with no code
  change. `FLARE_REDACT_PRESET` picks the preset; an unknown name stops the
  process at startup. It is the only module marked as having side effects.
- Add `flare-redact/sentry`. `Sentry.init({ dsn, ...sentryRedact({ preset:
  'gdpr' }) })` redacts error events, transactions, spans, Sentry Logs and
  breadcrumbs before they are sent, masks cookies whole, and keeps Sentry's own
  fields (event, trace, span and debug ids, release, timestamps, SDK metadata,
  the file and function of each stack frame) exactly, so grouping, tracing and
  source maps keep working even with `preset: 'strict'`. A field is put back
  only where Sentry keeps it and only when its value has the shape that field
  has and no detector but entropy fires on it, so `extra.release`, a request
  field called `sid` or an email in an exception type is redacted like any
  other user data. A stack frame's file is kept only when it names a file and
  has no query string. Cookies are masked whatever the options and wherever
  they sit: the request, the response context, span attributes, breadcrumbs.
  The caller's event is never written to, frozen or not. Checked against
  `@sentry/node` 11: `sentryRedact(opts, { traceLifecycle: 'stream' })` leaves
  out `beforeSendTransaction`, which Sentry 11 no longer calls and warns about.
  Two things Sentry sends pass through no hook and so cannot be redacted here:
  the release-health session and the trace header carrying the root span name.
- `flare-redact init` recognises the Sentry SDKs and prints the no-code
  `--import` line alongside `wrapConsole`.

### Stop a secret before the commit exists

- Add `flare-redact --staged`: scan only the lines the next commit adds, read
  from the staged diff, and report each finding at its line in the staged file.
  A commit is stopped for what it introduces, not for old findings elsewhere in
  the file, and a renamed file is compared with its old path, so moving a file
  reports nothing. Files that change type and files a `.gitattributes` rule
  marks `-diff` or `binary` are scanned too, and line numbers do not depend on
  the repository's diff settings. `--exclude`, `--max-file-size` and the default
  excluded directories apply.
- Add `flare-redact init --hook`, which writes a git pre-commit hook that runs
  it, preferring the project's own copy and falling back to the pinned release.
  An existing hook is kept unless `--force` is given; with husky, or a hooks
  folder shared outside the repository, it prints the line to add instead of
  writing anything, and it never writes through a symlink. If Node is not on the PATH of the git client, the hook lets
  the commit through and says so rather than block every commit.

### Scans that do not cry wolf

- `--scan` and `--staged` leave out `generic_assignment` findings whose value
  is plainly code: a variable or template (`${SECRET}`, `$DB_PASSWORD`,
  `{{ secret }}`), an environment read (`process.env.TOKEN`,
  `os.getenv("KEY")`, `ENV["KEY"]`), a field named like a secret
  (`config.apiKey`, `user.password`), a call with no arguments, a type
  (`password: string`), the variable of the same name, or a placeholder. It
  does not try to understand code: from the operator to the end of the line
  there must be exactly one of those forms and nothing else but closing
  punctuation or a comment. A default value, a second argument, a string, a
  number, or a `.env` and YAML style `DB_PASSWORD=value` keeps the finding. A
  more specific finding under a dropped assignment is still reported.
  `--no-code-filter` turns it off.
- Redaction is not affected. `redact()`, `scan()` from code, the detector
  pack and the Python, Go and Rust engines behave exactly as in 1.8.0: an
  assignment is masked whether its value is code or not.
- Exclude globs are matched with a table instead of a regular expression, so a
  pattern with several `**` no longer takes unbounded time on a deep path.
- `flare-redact init /absolute/path` reads that directory.

### Docs

- The README has no long dashes, its version and CI badges point at fresh URLs
  so a cached image cannot show an old release, and a test keeps the detector
  and language counts in the badges equal to what ships.
- The website playground was still running the August build, without the 1.7.0
  fixes. It is rebuilt from this release, and a test now fails when the bundle
  and the shipped detectors differ.

## 1.8.0 (2026-11-14)

### Simpler setup

- Add presets, so a caller names a goal instead of a list of tags:
  `logs` (defaults plus phone numbers), `llm` (every personal identifier plus
  the `entities` recogniser), `gdpr` (`llm` plus network, device and wallet
  identifiers) and `strict` (every detector). `redact(text, { preset: 'llm' })`,
  `--preset` on the CLI and the gateway, and `FLARE_REDACT_PRESET`. `enable`
  and `disable` apply on top and `only` ignores a preset. An unknown name throws
  `ERR_UNKNOWN_PRESET`; the gateway refuses one at startup and answers a client
  that sends one with HTTP 400.
- Add `flare-redact init`. It reads `package.json`, prints a ready-to-paste
  step for each library it recognises (openai, `@anthropic-ai/sdk`, pino,
  winston, express, with console as the fallback) and never edits source
  files. `--ci` writes a GitHub workflow that runs `flare-redact --scan` on
  every pull request, and keeps an existing one unless `--force` is given.
- Export `PRESETS` and the `Preset` type.

No existing option changed meaning; code without `preset` behaves as before.

## 1.7.0 (2026-11-06)

### Security: printed values and broken PEM blocks (GHSA-2jx3-6xv8-798v)

- IBANs printed in groups of four (`GB82 WEST 1234 5698 7654 32`) are masked by
  the default policy. Groups may be separated by spaces, no-break spaces, thin
  spaces or narrow no-break spaces. The match stops at each country's registry
  length, so a currency code or BIC after the number is left alone, and the
  check digits are still validated.
- US SSNs, Brazilian CPFs and German tax IDs written with spaces are masked like
  their compact forms.
- A private key whose END footer is missing or carries another label is masked
  through that footer, or to the end of the input when no footer follows. Before,
  such a block passed through unmasked. `redactStream()` buffers it the same way.
- The fixes ship in all four engines (Node, Python, Go and Rust) and in the FRS-1
  pack, which moves to version 1.7.0, with new conformance cases. Thanks to
  roshcompanylabs for the report.

### Free-text PII without a model

- Add `enable: ['entities']` (or `entities: true`): a model-free recogniser for
  `private_person`, `private_address`, `private_phone`, `private_date`,
  `account_number`, `private_handle`, `private_url` and `secret`, the label set
  of OpenAI's privacy-filter. It combines cue phrases in the 24 library
  languages, name lists, address, phone and date shapes, context scoring and
  propagation to later mentions of a name.
- Add `recognizeEntities()`, `createEntityRecognizer()`, `ENTITY_LABELS` and the
  `flare-redact/entities` subpath. The labels are ordinary detectors, so
  `disable`, `only`, vaults, every replacement mode, streams, the CLI and the
  gateway take them.
- Add `npm run benchmark:entities` and a hand-labelled corpus. On a holdout
  written after tuning stopped, the first run reached 84.1% F1 with 12.0% of PII
  characters left visible, against 35.1% F1 and 67.4% for the regex detectors
  alone.
- Every pattern is bounded; 200,000-character hostile inputs finish in
  milliseconds and the suite checks it.

### Fixes

- The label-only `person_name` detector no longer runs across a line break:
  `Name: Fatima Haddad` followed by `Address: ...` used to take
  `Fatima Haddad\nAddress`. Fixed in all four engines.

## 1.6.1 — 2026-08-09

### NeMo Guardrails interoperability

- Add a deterministic, no-network NeMo Guardrails IORails + FlareFlow example.
  It consumes the OpenAI-shaped tool-call boundary that the application executes,
  resolves the tool through a trusted local registry, and authorizes protected
  values immediately before execution.
- Prove both sides with runtime assertions: a structurally valid HTTP call cannot
  receive a protected database credential, while the approved database sink can
  restore it only at the configured JSON Pointer path and within its budget.
- Publish an original integration guide, add it to the guide hub, homepage,
  sitemap, README, and LLM-readable documentation, and run the example in CI.
- Document the exact division of responsibility: NeMo validates tool
  allowlists/schemas and FlareFlow enforces provenance-aware declassification.
  No NVIDIA logo or endorsement claim is used; the compatibility references are
  nominative and carry an explicit independence notice.

No runtime API changed. Existing FlareFlow policies remain fully compatible.

## 1.6.0 — 2026-08-09

### FlareFlow: deterministic information-flow control for agents

- Add `flare-redact/agent` with `createAgentFlow()`, a model-independent
  declassification boundary for tool-using agents. Every protected value keeps
  runtime provenance — source and detector — and is restored only when an
  operator capability also matches the runtime-resolved sink and exact JSON
  Pointer destination.
- Add cumulative per-capability use limits and sink-wide use, unique-value, and
  UTF-8 byte budgets across model turns. Authorization preflights the complete
  call: one forged, expired, foreign-flow, key-position, wrong-source,
  wrong-detector, wrong-sink, wrong-path, or over-budget occurrence blocks the
  whole call without partial restoration or budget consumption.
- Use opaque 128-bit Web Crypto tokens, bounded TTL mappings and audit history,
  transactional protection and revocation, non-reentrant audit delivery,
  trusted final-app restoration, and value-free decisions and snapshots.
  Cycles, shared references, maps, sets, errors, URLs, symbols, sparse arrays,
  and descriptors follow the core graph safety contract.
- Publish the normative [FlareFlow 1 specification](spec/FLAREFLOW.md), including
  the threat model, state machine, capability syntax, atomicity rules, security
  invariant, resource bounds, and explicit limitations.

### One policy from every runtime

- Add operator-controlled `/v1/flows` endpoints to the sidecar for protect,
  inspect, authorize, trusted restore, snapshot, and deletion. Clients cannot
  supply or widen flow policy; invalid policies fail gateway startup.
- Add TTL- and count-bounded in-memory flow storage, a Prometheus active-flow
  gauge, value-free debug events, safe HTTP 403 decisions, health status, and
  complete gateway tests for enabled, denied, disabled, and invalid-policy paths.
- Add `RemoteAgentFlow` to the standard-library Python client and
  `RemoteAgentFlow` / `OpenAgentFlow` to the standard-library Go client,
  including safe structured denial details.

### Reproducible evaluation and documentation

- Add a deterministic benchmark with 700 exact-token attack trials across seven
  policy-violation families and 300 utility trials, comparing a shared vault, a
  tool-scoped vault, and FlareFlow. The benchmark scope explicitly excludes
  general prompt injection and semantic leakage claims.
- Add a no-network runnable agent example, CI coverage for the benchmark and
  example, complete README and gateway integration guidance, and a research
  preprint with a reproducible evaluation protocol.

No existing API changed behavior. FlareFlow is opt-in, and the gateway endpoints
remain disabled until an operator supplies and enables a policy.

## 1.5.1 — 2026-08-06

### Actually zero dependencies

- Remove the `undici-types` runtime dependency. Nothing imported it, but npm
  installed it with every copy of this package, which made "zero-dependency" a
  claim rather than a fact. `npm install flare-redact` now adds exactly one
  package. TypeScript consumers are unaffected: the type it existed to satisfy
  comes from their own `@types/node`.

### A CLI that explains itself

- Add `flare-redact help [topic]`. A flag list tells you a flag exists and
  nothing about when to reach for it, so ten topics — `detectors`, `modes`,
  `vault`, `scan`, `files`, `gateway`, `library`, `sdks`, `env` and
  `exit-codes` — answer the question behind the flag.
- Any detector id is also a topic: `flare-redact help email` explains what that
  detector finds, whether it runs by default, its tags, and how to select or
  drop it.
- A name that matches nothing suggests the nearest one and lists the index,
  rather than failing with nothing to go on. Unresolved help goes to stderr and
  exits 2, so it never pollutes a piped report.
- `flare-gateway help` and `flare-redact gateway help` now work alongside
  `--help`, and an unknown flag on either CLI points at the help.

### Documentation corrections

- The Python and Rust engines are not published to PyPI and crates.io. The
  README, both SDK READMEs and `help sdks` gave registry commands that do not
  work; they now give the repository installs that do, and say why. The Go
  module was and remains installable with `go get`.
- The README badge claimed 56 detectors; there are 82.
- The CI example and the docs site still pinned `1.4.1`, and the playground
  bundle was still the 1.4.x build. All three now track the current release.
- README documents the new `help` command and states plainly that installing
  from npm brings the JavaScript engine only — no Python, Go or Rust code.

No runtime API changed behaviour.

## 1.5.0 — 2026-08-06

The two things that kept this library out of most estates: it only spoke
JavaScript, and using it meant changing code. Both are addressed here.

### A specification, so four engines cannot drift

- Add **FRS-1** (`spec/SPEC.md`), a normative description of how a detector pack
  is written and executed — the pattern subset, the scan algorithm, overlap
  resolution, confidence, replacement modes, keyed transforms, vault semantics
  and failure behaviour — in enough detail that independent implementations
  produce byte-identical output.
- Add `spec/detectors.json`, the portable profile of the detector set (81
  detectors), and `spec/detectors.schema.json` describing its shape.
- The pattern subset forbids every construct whose meaning differs between
  JavaScript, Python, Go and Rust — lookaround, backreferences, `\b \d \w \s`,
  `\p{…}`, inline flags and anchors — and replaces them with explicit
  `boundary`, `reject`, named validators and the `{{ANY}}` / `{{L}}` tokens. It
  is RE2-safe by construction, so a pack cannot introduce catastrophic
  backtracking into a host process.
- Add `spec/conformance/`: 121 cases covering every detector's positives and
  negatives, overlap resolution, zero-width evasion, every replacement mode,
  keyed-transform vectors, structured input, allowlists, terms, confidence
  thresholds and limits. Every engine's test suite runs it.

### Python, Go and Rust SDKs

- **Python** (`sdk/python`, standard library only): the full engine, vaults and
  sessions, a `logging` filter *and* formatter — the formatter because a
  traceback is only rendered at format time and a secret passed to the function
  that raised is in it — duck-typed OpenAI and Anthropic client wrappers, a
  gateway client, and a CLI whose exit codes match the JavaScript one.
- **Go** (`sdk/go`, standard library only): the full engine, `Policy.RedactJSON`
  for structs, vaults and sessions, an `slog.Handler` that covers every log line
  in the process, an `http.RoundTripper` that redacts request bodies for the
  hosts you name, and a gateway client. Map traversal is sorted, because finding
  order and placeholder numbering are observable and Go randomises map iteration.
- **Rust** (`sdk/rust`, `regex` + `serde` + `serde_json`, `#![forbid(unsafe_code)]`):
  the full engine over `serde_json::Value`, vaults, sessions and stream
  restoration. SHA-256 and HMAC are implemented in-crate for the same reason the
  reference implementation does it, and are tested against the RFC 4231 and
  FIPS 180-4 vectors.

### The sidecar gateway

- Add `flare-redact gateway` and the `flare-gateway` binary: a reverse proxy that
  redacts request bodies on the way out and restores the originals on the way
  back, so an application integrates by changing one base URL and nothing else.
- Restoration is per-request and vault-backed. Streamed responses are restored
  incrementally, holding back the longest suffix that could still be the start of
  a placeholder, with substituted values escaped for the JSON string context that
  SSE frames use.
- JSON path selection (`messages[*].content`) redacts what a human typed without
  rewriting model names or tool schemas. Multiple upstreams route by prefix,
  longest match first.
- Adds `/v1/redact`, `/v1/scan`, `/v1/detectors` and server-side `/v1/sessions`
  so any language has a redaction service to call, plus `/healthz`, `/readyz` and
  Prometheus `/metrics`.
- Security defaults: loopback binding, optional bearer token with a constant-time
  comparison, hop-by-hop headers stripped, redirects not followed, bodies capped,
  the gateway's policy layered *over* a caller's so no client can widen it, and a
  client-supplied `transformSecret` rejected outright. The upstream
  `Authorization` header is forwarded untouched — it is the credential, not the
  secret. Audit lines carry counts, never content.
- Ships `docker/Dockerfile` (multi-stage, non-root, healthchecked),
  `docker/docker-compose.yml` and an annotated example configuration.

### Library additions

- Add `flare-redact/pack`: `loadPack()` compiles an FRS-1 document into ordinary
  detectors, so a pack participates in overlap resolution, `enable`/`disable`,
  vaults and every adapter exactly like a built-in.
- Add `RedactOptions.detectors` to replace the built-in set with a pack's.
- `Detector` gains `boundary` and `reject` — the portable spellings of `\b` and a
  trailing negative lookahead — so custom detectors work in engines without
  lookaround.
- Capture-group offsets now come from the regular expression's own match indices
  rather than a substring search, which is exact when the captured text also
  occurs earlier in the match.
- Compiled scan patterns are cached per source pattern instead of being rebuilt
  on every call.

### Verification

- The suite grows from 198 to 341 tests on the Node side, including the 121
  conformance cases and the pack-loader guards. Alongside it: 87 Python tests, 18
  Go tests and 19 Rust tests, all running the same conformance corpus. CI adds
  Python 3.9–3.13, Go and Rust jobs, a `spec:sync` drift check and a Docker image
  build.
- No existing runtime API changed behaviour.

## 1.4.1 — 2026-08-04

### Search discovery and documentation

- Add an indexable developer-guide hub plus focused, original guides for
  JavaScript PII redaction, Node.js log secret redaction, LLM prompt privacy,
  and scoped MCP/tool restoration. Each page includes tested code, explicit
  security boundaries, authorship, a canonical URL, social metadata, and
  structured article data.
- Link the guides from the live playground and package README, point package
  metadata at the documentation site, and expand the XML sitemap from one HTML
  page to six purpose-specific search pages.
- Refresh the landing page title, description, software metadata, navigation,
  and playground release label for the universal middleware and scoped tool
  boundary introduced in 1.4.0.

### Verification

- Add automated documentation tests for unique titles and canonicals, required
  metadata, valid JSON-LD, local-link integrity, sitemap coverage, and the live
  release label. The complete suite grows from 194 to 198 tests. Runtime APIs
  and redaction behavior are unchanged.

## 1.4.0 — 2026-08-04

### Universal integration

- Add `flare-redact/middleware`, a zero-dependency boundary for any SDK method,
  route handler, queue consumer, webhook, RPC function, telemetry exporter, or
  persistence call. `process()` / `processAsync()` handle individual values;
  `wrap()` preserves method `this`, supports synchronous and promised results,
  and can protect all inputs, selected plain-data argument indexes, outputs, or
  both; `wrapAsync()` supports asynchronous local semantic providers.
- Support `redact`, `observe`, and fail-closed `block` actions. Finding callbacks
  and `RedactionBlockedError` always contain value-free metadata even when the
  underlying policy opts into raw scan values.
- Add a runnable `universal-boundaries` example and smoke-test it in CI.

### Agent and MCP security

- Add `createScopedToolBoundary()`, with an independent reversible vault per
  runtime-owned tool or trust domain. A placeholder transplanted by a model into
  another tool's arguments remains opaque, while same-scope restoration and a
  final trusted `restoreForApp()` continue to work.
- Bound active scopes, reject invalid scope names and cross-scope custom
  placeholder collisions, support narrow or complete reset, and preserve the
  existing `createToolBoundary()` API for backward compatibility.
- Document the legacy shared-vault threat explicitly: one unscoped boundary
  must not be shared across mutually untrusted tools.

### Verification

- Add adversarial coverage for cross-tool placeholder exfiltration, same-tool
  JSON arguments, unknown placeholders, trusted final-app restoration, reset,
  scope limits, and custom collisions. Add middleware coverage for every action,
  value-free events/errors, sync and promised outputs, method binding, and async
  semantic providers. Extend the graph/vault benchmark with wrapped middleware
  and scoped tool round trips. The suite grows from 181 to 194 tests.

## 1.3.0 — 2026-07-27

### CLI

- Scan a complete project with `flare-redact --scan .`. Directory arguments
  are expanded recursively in deterministic order, overlapping inputs are
  deduplicated, and every finding keeps its file, line, and column for pretty,
  JSON, and SARIF output.
- Compile the detector policy once per CLI invocation and reuse it across every
  discovered file instead of rebuilding detector and allowlist state per file.
- Keep repository scans practical and safe by default: do not follow symlinks,
  skip binary files and directory-discovered files larger than 1 MiB, and
  exclude `.git`, `.hg`, `.svn`, `node_modules`, and `vendor` trees.
- Add repeatable `--exclude <glob>`, human-readable
  `--max-file-size <bytes|kb|mb|gb>`, and `--no-default-excludes` controls.
  Explicit file arguments retain their previous behavior and are not silently
  dropped by the directory size or binary guards.
- Extend value-free JSON reports with `filesScanned`, `pathsSkipped`, and
  per-reason skip counts, making CI coverage visible without leaking contents.
- Let Node drain stdout before the executable exits, preventing JSON, SARIF,
  and pretty reports larger than the operating-system pipe buffer from being
  silently truncated.
- Replace the copy-ready GitHub Actions pipeline with one direct project scan;
  consumers no longer need a shell-specific `git ls-files | xargs` pipeline.

### Verification

- Add end-to-end CLI coverage for recursive findings, default and custom
  exclusions, binary and oversized file guards, symlink safety, overlapping
  input deduplication, explicit opt-outs, scan statistics, and invalid size
  handling, plus complete large-report flushing. The suite grows from 174 to
  181 tests.

## 1.2.0 — 2026-07-24

### Detection

- Add a learned **secret-confidence classifier** to cut false positives from
  generic detectors. When `refineConfidence` is enabled, a small logistic-
  regression model scores each match from a detector marked `refine` (currently
  `high_entropy`) as a real secret versus a benign look-alike (UUID, git SHA,
  digest, object id, slug, dictionary word) and nudges its confidence. Pair with
  `minConfidence` to drop the noise. Checksum-validated detectors are never
  touched.
- The model is character-level logistic regression trained offline by
  `scripts/train-confidence-model.mjs` and shipped as fixed weights in
  `src/confidence-model.ts`, so the runtime stays zero-dependency, synchronous,
  and deterministic — no model download or native add-on, safe on edge and in
  the browser.
- Export `secretProbability`, `extractFeatures`, `shannonEntropy`, and the model
  from the package root and from the new `flare-redact/ml` subpath, so callers
  can build their own confidence filters.

### Detection (continued)

- Teach the opt-in `phone` detector formatted national numbers, not just bare
  E.164: `+90 532 123 45 67`, `(555) 123-4567`, and trunk-0 forms like
  `0532 123 45 67`. Candidates are digit-count validated (8–15) and dotted
  dates such as `07.24.2026` are rejected, so bare digit runs still never
  match.
- Add `gcp_service_account` (service-account JSON `private_key_id`) and
  `gcp_refresh_token` (`1//…` OAuth refresh tokens), both on by default.

### Runtimes

- Officially smoke-test the dependency-free core on **Bun and Deno** in CI on
  every push; publishing now requires those runtimes to pass. A new
  `scripts/runtime-smoke.mjs` exercises redaction, vault sealing via Web
  Crypto, and the ml classifier on any ESM runtime.
- Document React/browser usage: the core is plain ESM, tree-shakeable, and
  Web Crypto based — no Node built-ins outside the CLI and stream/logger
  adapters.

### CLI

- Add `--refine-confidence` to enable the classifier from the command line;
  pairs with `--min-confidence`.

### Verification

- Add `npm run benchmark:graph`, covering the paths adapter users actually hit:
  `redact()` on flat strings and deep object graphs, and reversible vault
  mint + restore round trips. Previously only `scan()` throughput was measured.
- Add direct unit tests for the shape-preserving transforms (keyed
  pseudonymization, Luhn-valid card surrogates, email and person stand-ins)
  and for object-graph traversal: `URL` / `URLSearchParams` rewriting, `Error`
  prototypes with custom properties, shared references, sparse arrays, symbol
  keys, and `Map`/`Set` entries. The suite grows from 162 to 170 tests.

## 1.1.0 — 2026-07-23

### Detection

- Catch AWS **secret** access keys, not just `AKIA…` key IDs: the new
  contextual `aws_secret_key` detector matches 40-character secrets in
  assignments (`AWS_SECRET_ACCESS_KEY=…`, `aws_secret_key: …`,
  `"secretAccessKey": "…"`) in env, YAML, and JSON form, and wins overlap
  resolution against the generic assignment detector. A bare 40-character
  string with no context is never flagged.
- Add 19 service detectors with distinctive low-false-positive formats, all on
  by default: `openrouter_key`, `huggingface_token`, `groq_key`, `xai_key`,
  `perplexity_key`, `replicate_token`, `vault_token` (HashiCorp),
  `databricks_token`, `airtable_pat`, `postman_key`, `linear_key`,
  `figma_token`, `notion_token`, `doppler_token`, `supabase_key`,
  `netlify_token`, `stripe_webhook_secret`, `mailgun_key`, and
  `discord_webhook` URLs.
- Exclude `sk-or-…` (OpenRouter) from the `openai_key` pattern so OpenRouter
  keys are labeled correctly.

### National IDs

- Add five checksum-validated, opt-in national identifiers: France NIR
  (`fr_nir`, INSEE mod-97 key with Corsican 2A/2B departments), India Aadhaar
  (`in_aadhaar`, Verhoeff), Australia TFN (`au_tfn`, weighted mod-11), China
  resident ID (`cn_resident_id`, ISO 7064 mod-11,2 with birth-date check), and
  Japan My Number (`jp_my_number`, weighted mod-11). Enable by country tag
  (`enable: ['fr']`) or all at once (`enable: ['pii']`).

### CLI

- Add `--min-confidence <0-1>` to drop low-confidence findings from any output.
- Add `--include-values` to opt scan reports into raw matched values
  (previously only available via the library API).
- `--version` now reads the real package version instead of a hard-coded
  string, and `--help` documents `fpe` as a deprecated alias of `pseudonym`.

### Verification

- Checksum vectors for the five new national IDs are cross-checked against
  independently computed known-answer examples (including the documented
  NIR, resident-ID, and My Number samples). Every new service detector has a
  detection, labeling, and masking test. The suite grows from 139 to 153
  tests.
- Update repository metadata after the move to the `flare-collection`
  organization so npm provenance can verify automated releases.

## 1.0.1 — 2026-07-23

### Fixed

- Label Anthropic API keys (`sk-ant-…`) with a dedicated `anthropic_key`
  detector instead of reporting them as OpenAI keys. Masks now keep the
  identifying `sk-ant-` prefix; `openai_key` no longer matches `sk-ant-`
  values.

### Verification

- Verify the zero-dependency SHA-256 and HMAC-SHA-256 implementations against
  the FIPS 180-4 and RFC 4231 known-answer vectors, differentially against
  `node:crypto` across key and block-size boundaries, and pin down
  `deriveBytes` counter-mode derivation and `hmacFingerprint` truncation.
  The suite grows from 129 to 139 tests.

## 1.0.0 — 2026-07-23

### Production boundaries

- Sanitize credentials, path segments, query values, and fragments inside HTTP
  URL strings; export `redactUrl()` for standalone use.
- Redact complete OpenAI and Anthropic message structures, including tool-call
  arguments, and restore streamed OpenAI tool arguments and Anthropic partial
  JSON across arbitrary chunk boundaries.
- Add `flare-redact/tool` with one-way tool/MCP helpers and a reversible,
  conversation-scoped `createToolBoundary()` for agent loops.
- Make stream redaction record-aware for multiline PEM private keys, fail closed
  on unterminated keys, and bound buffered record size.

### Safe and stable core

- Omit raw secret values from `scan()` and `scanAsync()` findings by default.
  Trusted diagnostics can opt in with `includeValues: true`.
- Preserve cycles and shared references during redaction; traverse `Map`, `Set`,
  enumerable symbols, `Error`, `URL`, and `URLSearchParams`.
- Make global/sticky allow-list and sensitive-key regular expressions
  deterministic across repeated values.
- Add stable `FlareRedactError` codes; resource and stream limits use
  `ERR_REDACTION_LIMIT`.
- Add `compilePolicy()` and make `createRedactor()` / `definePolicy()` reuse
  resolved detectors and matchers, including async operations.
- Replace bracket-specific streamed vault restoration with matching based on the
  actual placeholder set, including custom placeholder formats.

### Verification

- Expand the test suite from 112 to 129 production-focused tests covering HTTP
  URL leakage, tool/MCP boundaries, streamed tool arguments, circular graphs,
  complex built-ins, multiline keys, custom placeholders, and safe findings.
- Add package export and tarball validation to CI.
- Add a dedicated `0.9.x` to `1.0.0` migration guide.

See [MIGRATION.md](MIGRATION.md) before upgrading.

## 0.9.0 — 2026-07-23

### Security

- Replace 32-bit FNV correlation tokens with keyed HMAC-SHA-256.
- Rename non-reversible shape preservation to `pseudonym`; retain `fpe` only as
  a deprecated compatibility alias and stop describing it as encryption.
- Add deterministic type-consistent `surrogate` mode.
- Require `transformSecret` for hash, pseudonym, and surrogate modes.
- Use opaque 96-bit random vault placeholders by default.
- Add PBKDF2-SHA-256 + AES-256-GCM authenticated vault persistence.
- Make CLI vault files encrypted by default and reject plaintext maps unless
  `--allow-plaintext-vault` is explicit.
- Add per-string input/finding limits and hostile-input benchmarks.

### Detection and resilience

- Add risk and confidence to findings and SARIF output.
- Add weighted risk-aware overlap resolution.
- Add opt-in contextual person-name, street-address, and birth-date detectors.
- Add sync and async semantic-provider hooks for local NER models.
- Detect bracket-obfuscated email addresses, spaced AWS keys, and tokens split
  with zero-width characters while preserving original character spans.
- Add reproducible latency and hostile-input scaling benchmarks.
- Change scan JSON to schema version 2.
- Make line/column calculation linear in input plus findings instead of rescanning
  the prefix for every finding.
- Add runnable OpenAI-compatible, Express + Pino, and copy-ready GitHub Actions
  CLI scan examples.

### Migration

- Upgrade Node.js to version 20 or newer. Opaque vault placeholders and encrypted
  vault persistence rely on the stable Web Crypto API.
- Set `transformSecret` in code, or `FLARE_REDACT_SECRET` for the CLI, when using
  deterministic protected modes.
- Set `FLARE_REDACT_VAULT_PASSWORD` before CLI `--vault` or `--restore`.
- Use `createVault({ placeholderStyle: 'readable' })` only if legacy predictable
  placeholders are required in a trusted local flow.
- Update scan-report consumers for schema version 2 and the `risk` and
  `confidence` fields.

## 0.8.0

- Add file-aware scan reports with line/column locations, safe JSON, and SARIF
  output for CI and code-scanning integrations.
