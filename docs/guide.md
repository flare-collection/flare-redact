# flare-redact guide

The complete documentation: every entry point, option and integration, with
examples. New here? Start with the [README](../README.md) for the two-minute
version. Coding assistants can read the same API in condensed form at
[`llms-full.txt`](https://flare-collection.github.io/flare-redact/llms-full.txt).

## Contents

- [Install](#install)
- [Practical guides](https://flare-collection.github.io/flare-redact/guides/)
- [Runnable examples](#runnable-examples)
- [Python, Go, Rust, Java and .NET](#python-go-rust-java-and-net)
- [Fluent Bit](#fluent-bit)
- [The sidecar gateway](#the-sidecar-gateway)
- [Redact anything](#redact-anything)
- [Redact by path](#redact-by-path)
- [Coming from fast-redact, pino redact, redact-secrets or deep-redact](#coming-from-fast-redact-pino-redact-redact-secrets-or-deep-redact)
- [Integrate any SDK or framework](#integrate-any-sdk-or-framework)
- [Redact prompts before they reach an LLM](#redact-prompts-before-they-reach-an-llm)
- [Ways to hide a value](#ways-to-hide-a-value)
- [Reversible redaction](#reversible-redaction)
- [Free-text PII without a model](#free-text-pii-without-a-model)
- [Contextual and model-assisted PII](#contextual-and-model-assisted-pii)
- [Learned confidence, fewer false positives](#learned-confidence-fewer-false-positives)
- [Build a private chat app](#build-a-private-chat-app)
- [Enforce information flow across agent tools](#enforce-information-flow-across-agent-tools)
- [Protect tool calls and MCP loops](#protect-tool-calls-and-mcp-loops)
- [Your own words](#your-own-words)
- [See what leaks, and why](#see-what-leaks-and-why)
- [Measure before you enforce](#measure-before-you-enforce)
- [Guard your logger in one line](#guard-your-logger-in-one-line)
- [Database query logs](#database-query-logs)
- [One policy, everywhere](#one-policy-everywhere)
- [Anonymize a dataset for staging](#anonymize-a-dataset-for-staging)
- [Clean test recordings and snapshots](#clean-test-recordings-and-snapshots)
- [Clean data frames and SQL tables](#clean-data-frames-and-sql-tables)
- [Guard what leaves your app](#guard-what-leaves-your-app)
- [Mask session replays](#mask-session-replays)
- [Streams](#streams)
- [Fail a build when a secret sneaks in](#fail-a-build-when-a-secret-sneaks-in)
- [CLI](#cli)
- [What it catches](#what-it-catches)
- [Multilingual secret vocabulary and IDs](#multilingual-secret-vocabulary-and-ids)
- [Custom detectors & allowlists](#custom-detectors--allowlists)
- [API](#api)
- [Security boundaries](#security-boundaries)
- [Why not a field allowlist?](#why-not-a-field-allowlist)

## Install

```bash
npm install flare-redact
```

Node 20+, and it runs in the browser and edge runtimes too, with zero dependencies.
Both module systems work:

```js
import { redact } from 'flare-redact';          // ES modules
const { redact } = require('flare-redact');     // CommonJS, Jest, older bundlers
import { redact } from 'flare-redact/lite';     // browsers and edge functions
```

`flare-redact/lite` is the same API without [free-text entity
recognition](#free-text-pii-without-a-model), about 44 KB gzipped instead of 74 KB.
Every secret detector and the pattern detectors for emails, cards, phones and IDs
are in it; `entities: true` throws `ERR_ENTITIES_UNAVAILABLE` there, and the `llm`
and `gdpr` presets run without entities.
Upgrading from `0.9.x`? Read the [`1.0 migration guide`](../MIGRATION.md). Existing
projects are not forced across the major version; upgrade explicitly with
`npm install flare-redact@^1.0.0`.

### Set up in one command

```bash
npx flare-redact init          # the lines to paste for openai, @anthropic-ai/sdk, ai, Sentry, pino, winston, express
npx flare-redact init --hook   # also stops any commit that adds a secret
npx flare-redact init --ci     # also writes .github/workflows/flare-redact.yml
```

`init` reads `package.json`, prints one ready-to-paste step per library it
recognises (console when there is no logger), and never edits source files.
`--hook` writes a git pre-commit hook that scans only the lines a commit adds
(with husky, it prints the line to add instead). `--ci` adds a workflow that runs
`flare-redact --scan` on every pull request.

### No code change at all

```bash
node --import flare-redact/register app.js
NODE_OPTIONS="--import flare-redact/register" FLARE_REDACT_PRESET=logs npm start
```

Every console method that prints data (`log`, `info`, `warn`, `error`, `debug`,
`trace`, `dir`, `table`, `assert`, `group` and the rest) is redacted before it is
written, so you can turn redaction on in a Dockerfile or a deploy setting
without opening the code. `FLARE_REDACT_PRESET` picks a [preset](#presets); an
unknown name stops the process at startup rather than leaving the logs
unredacted. Loggers that write to stdout themselves (pino, winston) have their
own one-line integrations [below](#one-policy-everywhere).

### Presets

Pick a goal instead of a list of detector tags:

| Preset | Adds to the defaults |
|---|---|
| `logs` | phone numbers |
| `llm` | every personal identifier (`pii`) plus names, addresses and other PII in prose (`entities`) |
| `gdpr` | `llm` plus IP and MAC addresses, coordinates, VINs and wallet addresses |
| `strict` | every detector, `high_entropy` included |

```js
redact(text, { preset: 'llm' });
const openai = wrapOpenAI(new OpenAI(), { preset: 'llm' });
const log = pino(pinoRedact({ preset: 'logs' }));
```

The CLI takes `--preset gdpr`, the gateway `--preset` or `FLARE_REDACT_PRESET`.
`enable` and `disable` apply on top of a preset and `only` ignores it. An unknown
name throws `ERR_UNKNOWN_PRESET` instead of quietly redacting less. Presets belong
to the Node package, the CLI and the gateway; the Python, Go and Rust clients
reach them through the gateway.

### React and the browser

The core is plain ESM with no Node built-ins, is tree-shakeable
(only `flare-redact/register` has side effects), and uses the standard Web
Crypto API, so `redact`,
`scan`, vaults, and the LLM helpers work unchanged in React, Vue, and edge
functions. CI smoke-tests the core on Bun and Deno on every push.

```jsx
import { redact } from 'flare-redact';

function SupportTicket({ text }) {
  // Mask pasted keys and card numbers before the ticket is rendered or sent on.
  return <pre>{redact(text)}</pre>;
}
```

Only the Node-specific entry points need Node: the `flare-redact` CLI, `/stream`,
`/pino`, `/winston`, `/recording` (it reads `node:buffer`), `/register` (it reads
`process`) and `/gateway`. One honest caveat: client-side redaction protects what
you *forward* (analytics, logs, LLM calls); it is not a substitute for
server-side redaction, since the original value already reached the browser.

### Using with AI coding agents

The docs site serves an [`llms.txt`](https://flare-collection.github.io/flare-redact/llms.txt)
and a condensed [`llms-full.txt`](https://flare-collection.github.io/flare-redact/llms-full.txt)
API reference, so coding assistants that read documentation get the current
API instead of guessing. If you use Claude Code, Cursor, or similar agents,
one line in your project rules (`CLAUDE.md`, `.cursor/rules`, `AGENTS.md`)
keeps generated code consistent:

```
For masking secrets/PII in logs, prompts, or datasets, use the flare-redact
package (API: https://flare-collection.github.io/flare-redact/llms-full.txt).
Do not write ad-hoc redaction regexes.
```

## Runnable examples

Clone the repository and run these small applications locally:

| Example | What it proves | Run |
|---|---|---|
| [`openai-privacy`](../examples/openai-privacy) | The model sees an opaque placeholder while the app receives the restored value | `npm --prefix examples/openai-privacy start` |
| [`ai-sdk`](../examples/ai-sdk) | The Vercel AI SDK middleware redacts prompts and tool results, and restores text, streams and tool calls | `npm --prefix examples/ai-sdk start` |
| [`express-pino`](../examples/express-pino) | Express keeps the original request while Pino receives a safe snapshot | `npm --prefix examples/express-pino run smoke` |
| [`universal-boundaries`](../examples/universal-boundaries) | Any SDK method is sanitized and cross-tool placeholder exfiltration is blocked | `npm --prefix examples/universal-boundaries start` |
| [`flareflow-agent`](../examples/flareflow-agent) | An injected model can carry an opaque secret token but cannot restore it at an unauthorized sink or path | `npm --prefix examples/flareflow-agent start` |
| [`nemo-guardrails-flareflow`](../examples/nemo-guardrails-flareflow) | A NeMo-validated tool call still cannot move a protected database value into an unauthorized HTTP sink | `npm --prefix examples/nemo-guardrails-flareflow start` |
| [`github-secret-scan`](../examples/github-secret-scan) | Pull requests fail when tracked source or configuration files contain detected secrets or PII | Copy the workflow into your repository |

Run `npm run build` and install an example's dependencies before its first run.

## Python, Go, Rust, Java and .NET

<a id="python-go-and-rust"></a>

The people who most need to keep data out of a prompt are usually not writing
JavaScript. There are now six engines, and they are not six ports: they all
execute the same [FRS-1 detector specification](../spec/SPEC.md) and are held to the
same [conformance corpus](../spec/conformance/), so a policy written once produces
identical output in every one of them.

Each engine is its own package. Installing `flare-redact` from npm gives you the
JavaScript engine and nothing else: no Python, no Go, no Rust, no JVM, no .NET,
and no dependencies of any kind.

| | Install | Docs |
|---|---|---|
| **Go** | `go get github.com/flare-collection/flare-redact/sdk/go` | [`sdk/go`](../sdk/go) |
| **Java** | from source for now, see below | [`sdk/java`](../sdk/java) |
| **.NET** | from source for now, see below | [`sdk/dotnet`](../sdk/dotnet) |
| **Python** | `pip install flare-redact` | [`sdk/python`](../sdk/python) |
| **Rust** | `cargo add flare-redact` | [`sdk/rust`](../sdk/rust) |

The Python and Rust engines are on PyPI and crates.io. To run a commit that is
not released yet, or to pin a tag, install them from this repository:

```bash
pip install "flare-redact @ git+https://github.com/flare-collection/flare-redact@v1.18.2#subdirectory=sdk/python"
```

```toml
flare-redact = { git = "https://github.com/flare-collection/flare-redact", tag = "v1.18.2" }
```

```python
from flare_redact import create_session

session = create_session(enable=["pii"])
safe = session.redact("Email the invoice to ada@example.com")
reply = session.restore(call_your_model(safe))
```

```go
policy, _ := flareredact.Compile(flareredact.Options{Enable: []string{"pii"}})
slog.SetDefault(slog.New(flareredact.NewSlogHandler(handler, policy)))
```

```rust
let policy = Policy::compile(Options::new().enable(["pii"]))?;
let safe = policy.redact_str("contact ada@example.com")?;
```

```java
Policy policy = Policy.compile(RedactOptions.builder().enable("pii").build());
String safe = policy.redactString("contact ada@example.com");
```

```csharp
builder.Logging.AddConsole().AddFlareRedact(new RedactOptions { Enable = { "pii" } });
```

Maven Central and NuGet packages for Java and .NET are on the way. Until they
are published, build `sdk/java` with `mvn install` and `sdk/dotnet` with
`dotnet pack`.

Each SDK is dependency-light on purpose (Python and Go use the standard library
only, the Java and .NET cores have no dependencies at all, Rust is `regex` plus
`serde`) because a redaction library
that expands your dependency tree is a security library that widened your attack
surface. Each also ships the integrations its ecosystem actually uses: a
`logging` filter and formatter, OpenAI/Anthropic client wrappers and
[pandas, Polars and DuckDB](#clean-data-frames-and-sql-tables) helpers in
Python, an `slog.Handler` and an `http.RoundTripper` in Go, Logback and Log4j 2
in Java, and Serilog and `Microsoft.Extensions.Logging` in .NET.

Drift is the reason this is a specification and not six ports. Detection logic
maintained in six hand-written copies diverges within a release or two, and a
redactor that behaves differently per language is worse than none, because the
team stops being able to reason about what leaves the process. The corpus runs in
all six test suites; a change that makes them disagree fails CI.

Detectors themselves are data. Write an [FRS-1 pack](../spec/SPEC.md) once and every
engine loads the same file:

```js
import { loadPack } from 'flare-redact/pack';
redact(text, { detectors: loadPack(acmePack).detectors });
```

A pack that uses a construct an engine cannot execute exactly (a lookahead, a
`\d` whose meaning differs between languages, a checksum it does not implement)
fails to load. Failing open is how a redactor leaks.

## Fluent Bit

When logs are collected by Fluent Bit, redact them on the node with the WASM
filter, before they reach Loki, Elasticsearch, Datadog or S3. It is the Rust
engine compiled to WebAssembly, so it catches what the other engines catch.

```text
[FILTER]
    Name             wasm
    Match            *
    WASM_Path        /etc/fluent-bit/flare-redact-fluent-bit.wasm
    Function_Name    flare_redact
    Accessible_Paths /etc/flare-redact
    WASM_Stack_Size  2M
    WASM_Heap_Size   8M
```

Keep the two size lines: Fluent Bit's 8 KB defaults are too small to compile
the detectors, and the heap bounds the largest record. `Function_Name` picks the policy: `flare_redact` (defaults), `flare_redact_pii`
(phone numbers too) or `flare_redact_label` (`[REDACTED:email]`). Anything else
goes in a `flare-redact.json` in an accessible path, with the same option names
as everywhere else. An invalid file, or a record that cannot be redacted, makes
the filter replace the record with `{"flare_redact_error": "..."}` instead of
passing it on. The `.wasm` is attached to every GitHub Release;
[sdk/fluent-bit](../sdk/fluent-bit) has the build steps and every option.

## The sidecar gateway

Sometimes the right amount of integration is none. The gateway is a reverse
proxy: point a vendor SDK's base URL at it, and request bodies are scrubbed on
the way out and the originals restored on the way in, streaming included.

```bash
docker run --rm -p 127.0.0.1:8787:8787 \
  -e FLARE_REDACT_ENABLE=pii \
  flare-redact-gateway --upstream https://api.openai.com
```

```diff
- OPENAI_BASE_URL=https://api.openai.com/v1
+ OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

That diff is the whole integration: no middleware, no wrapper, no import. It is
what makes this reachable for the estate where a Python service, a PHP monolith
and a Node worker all call the same vendor and none of them can grow a new
dependency this quarter.

Without Docker: `npx flare-redact gateway --upstream https://api.openai.com`.

```bash
# several vendors, and only the parts a human typed
flare-redact gateway \
  --route /openai=https://api.openai.com \
  --route /anthropic=https://api.anthropic.com \
  --paths 'messages[*].content,input,prompt,system'
```

Redaction uses a per-request vault, so `ada@example.com` leaves as
`[FR_EMAIL_9f2c…]` and comes back as itself. For a streamed reply the gateway
reads the JSON of each SSE event and restores every streamed field on its own
(`delta.content`, a tool call's `arguments`, `partial_json`), so a token split
across two events is restored exactly once. An original that lands in tool-call
arguments, or in an answer the request asked to be JSON, is escaped for that
JSON as well as for the event.

The header that authenticates you *to* the vendor is not the secret being hidden
*from* it: `Authorization` is forwarded untouched. Bodies and matched values are
never logged; the audit line carries counts. `/metrics` exposes Prometheus
counters, and `/v1/redact`, `/v1/scan` and `/v1/sessions` give any language a
redaction service to call.

Full documentation, including the security model and what it deliberately does
not do: [`docker/README.md`](../docker/README.md).

## Redact anything

Strings, arrays, and objects, recursively. The shape you pass in is the shape you
get back.

```js
import { redact } from 'flare-redact';

redact({
  user:     'bob@corp.com',
  password: 'hunter2',
  tokens:   ['ghp_' + 'b'.repeat(36)],
  note:     'my aws key is AKIAIOSFODNN7EXAMPLE',
});
// →
// {
//   user:     'b***@***',
//   password: '***',                     // sensitive field name
//   tokens:   ['ghp_***'],
//   note:     'my aws key is AKIA***',    // found inside free text
// }
```

Everything under a sensitive field name is masked, whatever its type: numbers
(`cvv: 123`), binary data, and every string or number inside an object or
array at any depth (`cookie: { name, value }`). Booleans, `null` and dates stay
as they are, so `hasPassword: true` is still readable. A masked number becomes
a string; a vault restores it as its decimal text.

## Redact by path

When you know where a value lives, name it. Path rules use the syntax of
fast-redact and pino's `redact` option, plus `**` for any depth:

```js
redact(event, {
  paths: [
    'user.password',             // one property
    'users.*.address',           // * is any one key or array index
    'items[*].card',             // same, in bracket form
    'req.headers["x-api-key"]',  // keys that are not identifiers
    '**.email',                  // this key at any depth, the top level included
  ],
});
```

- The value at a path is masked whole, even when it is an object or a number.
  `null` and `undefined` stay as they are.
- `remove: true` deletes the property, or the array element, instead.
- `mask` and `mode` apply as usual: `mask: '[REDACTED]'`, `mode: 'label'` gives
  `[REDACTED:sensitive_path]`, a vault mints `[SENSITIVE_PATH_1]` and restores it.
- Detectors and sensitive key names still run on everything else. For the old
  behaviour only, pass `{ paths, detectors: [], redactKeys: false }`.
- `scan` reports each matched value once as a `sensitive_path` finding.
- The input is never changed, frozen objects included. Cycles are fine; a path
  that is not there is skipped. A malformed path throws `ERR_INVALID_PATH`.

Path rules are part of the JavaScript package. The Python, Go, Rust, Java and .NET
engines take sensitive key names and detectors, not paths.

## Coming from fast-redact, pino redact, redact-secrets or deep-redact

| You have | In flare-redact |
|---|---|
| `fastRedact({ paths, censor })` | `compilePolicy({ paths, mask })`, then `policy.redact(obj)` |
| `remove: true` | `remove: true` |
| `serialize` | `redact()` returns a copy; call `JSON.stringify` yourself |
| pino `redact: [...]` | keep it and spread `pinoRedact()` next to it, or move the list to `pinoRedact({ paths })` |
| deep-redact `list: ['email']` | `paths: ['**.email']` |
| redact-secrets / is-secret | nothing to set: key names such as `db_password` and `accessToken` are built in |

The listed paths come out the same. The difference is everything you did not list:
an email or a key inside a message, a token in a URL query, a password in an error
string. [The migration guide](https://flare-collection.github.io/flare-redact/guides/migrate-to-flare-redact/)
has tested before and after output for each library, and `bench/object-redactors.mjs`
measures speed and coverage on your machine. fast-redact is faster when the paths
are all you need; flare-redact reads every value, which costs more and catches more.

## Integrate any SDK or framework

`flare-redact/middleware` puts one compiled policy around plain-data function
boundaries. It works without framework dependencies: analytics SDK methods,
server-action payloads, queue consumers, webhook clients, RPC functions,
database writes, and telemetry exporters all use the same boundary shape.

```js
import { createRedactionMiddleware } from 'flare-redact/middleware';

const boundary = createRedactionMiddleware({
  policy: {
    enable: ['high_entropy'],
    refineConfidence: true,
    minConfidence: 0.65,
  },
  onFindings(event) {
    audit.info({
      boundary: event.name,
      count: event.findings.length,
      detectors: event.findings.map((finding) => finding.detector),
    }); // finding metadata is always value-free
  },
});

analytics.track = boundary.wrap(analytics.track, { name: 'analytics.track' });
await analytics.track('checkout', { email, authorization });
// analytics receives a redacted copy; the caller's object stays unchanged
```

The same boundary supports three deployment modes:

```js
createRedactionMiddleware({ action: 'redact' });  // default: sanitize and continue
createRedactionMiddleware({ action: 'observe' }); // report only, change nothing
createRedactionMiddleware({ action: 'block' });   // throw RedactionBlockedError
```

Use `process(value)` directly inside framework hooks. `wrap()` handles sync and
promise-returning functions while preserving method `this`; `wrapAsync()` adds
async local `semanticProvider` support. Inputs are protected by default, and
`{ output: true }` also protects returned values. For signatures containing
framework-native request/response objects or callbacks, protect only plain-data
arguments (`{ input: [1] }`) or call `process(request.body)` explicitly; do not
clone a native `Request`/`Response` object.

## Redact prompts before they reach an LLM

Your app sends user data to OpenAI or Anthropic. Somewhere in that prompt is a
customer's email, an API key, or a card number, and now it's left your systems.
Wrap the client once, and detected secrets are stripped from prompts and put back
in the reply. The model never sees those original values; your code keeps the
references it needs.

```js
import { wrapOpenAI } from 'flare-redact/llm';

const openai = wrapOpenAI(new OpenAI());

const res = await openai.chat.completions.create({
  model: 'gpt-4o',
  messages: [{ role: 'user', content: 'Email the invoice to alice@corp.com, card 4242 4242 4242 4242' }],
});
```

```
your app sends  →  Email the invoice to alice@corp.com, card 4242 4242 4242 4242
the model sees  →  Email the invoice to [FR_EMAIL_7f2a…], card [FR_CREDIT_CARD_19be…]
your app gets   →  Sent to alice@corp.com. Card 4242 4242 4242 4242 wasn't stored.
```

The same wrapper covers the Responses API: `openai.responses.create` has its
`input` and `instructions` redacted and its reply restored, including the
streamed `response.output_text.delta` and `response.function_call_arguments.delta`
events. On both APIs the `user` id and the `metadata` are redacted too, since
they often hold an email or a customer id.

`wrapAnthropic` does the same for `messages.create`, including the system prompt
and `metadata.user_id`.
Both wrappers redact complete message structures, including tool-call arguments.
Streaming text, OpenAI tool arguments, and Anthropic partial JSON are restored
even when a placeholder is split across chunks. Inside tool arguments, partial
JSON and JSON-mode output (`response_format`), restored values are JSON-escaped,
so the JSON still parses and keeps its structure. There's a `redactPrompt(text)`
too if you'd rather hold the vault yourself.

### Every provider through the Vercel AI SDK

On the [Vercel AI SDK](https://ai-sdk.dev), one middleware covers every
provider it supports:

```js
import { generateText, wrapLanguageModel } from 'ai';
import { openai } from '@ai-sdk/openai';
import { flareRedactMiddleware } from 'flare-redact/ai-sdk';

const model = wrapLanguageModel({
  model: openai('gpt-4o'),
  middleware: flareRedactMiddleware({ preset: 'llm' }),
});

const { text } = await generateText({ model, prompt: 'Email the invoice to alice@corp.com' });
```

Swap `openai(...)` for `anthropic(...)`, `google(...)`, `bedrock(...)`,
`mistral(...)` or any other AI SDK provider; the middleware stays the same. It
works with AI SDK 5, 6 and 7, with `generateText`, `streamText`, structured
output and multi-step tool loops, and takes the same options as `wrapOpenAI`.

On each model call:

- System, user and assistant text, reasoning, tool-call inputs and tool results
  are redacted to opaque placeholders before the provider sees them. Roles,
  tool names and ids, and `providerOptions` (cache control, for example) are
  left alone.
- Text, reasoning and tool calls in the result are restored, streamed or not,
  including placeholders split across chunks. A value restored inside JSON (a
  tool call's input, structured output) is escaped, so the JSON still parses.
- File and image parts pass through unchanged. If a document may hold personal
  data, redact its text before you attach it.
- Raw provider chunks and the `request` and `response` bodies are left as they
  were: they record what actually crossed the wire.

Each call gets its own vault, as with `wrapOpenAI`. Pass a session to keep one
vault for a whole conversation, so a value keeps the same placeholder in every
step and turn. The redacted history then stays identical from one call to the
next, which keeps provider prompt caching working:

```js
import { createSession } from 'flare-redact/session';

const middleware = flareRedactMiddleware({ session: createSession({ preset: 'llm' }) });
```

Like `wrapOpenAI`, the middleware restores any placeholder from the call into
any tool call before the AI SDK runs your tools. It does not stop a
prompt-injected model from moving a value from one tool to another; when tools
sit in different trust domains, use the scoped boundaries in
[Protect tool calls and MCP loops](#protect-tool-calls-and-mcp-loops) or
[FlareFlow](#enforce-information-flow-across-agent-tools).

### LangChain agents

One middleware for agents made with `create_agent` (Python, LangChain 1.0 or
later) or `createAgent` (JavaScript, LangChain 1.2.29 or later):

```python
from langchain.agents import create_agent
from flare_redact.langchain import FlareRedactMiddleware  # pip install "flare-redact[langchain]"

agent = create_agent(
    "openai:gpt-5",
    tools=[send_email],
    middleware=[FlareRedactMiddleware(enable=["pii"])],
)
```

```js
import { createAgent } from 'langchain';
import { flareRedactMiddleware } from 'flare-redact/langchain';

const agent = createAgent({
  model: 'openai:gpt-5',
  tools: [sendEmail],
  middleware: [flareRedactMiddleware({ enable: ['pii'] })],
});
```

On each model call:

- The system prompt, messages, earlier tool calls and tool results are redacted
  on copies before the provider sees them. A value found in one message is
  hidden in all of them, so a password the user gave as `password: hunter2xyz`
  stays hidden when a later message only says `hunter2xyz`.
- The reply is restored before LangChain reads it. Tools run with the real
  arguments and structured output is validated with the real values. The agent
  state and `stream_mode="messages"` hold the real values too, also when a
  placeholder is split across chunks.
- A value keeps its placeholder on every turn, which keeps the provider's prompt
  cache working. Pass `placeholder_key` (`placeholderKey`) to keep them after a
  restart or across processes.

LangChain has a `PIIMiddleware` of its own. It handles five types (email,
credit card, IP, MAC address, URL) and the regular expressions you add, and what
it masks stays masked. Use this one when the prompts can hold API keys, tokens,
passwords or national IDs, or when tools and users need the real values back.

What to know before you rely on it:

- **List it first.** The middleware after it then works with placeholders too,
  and what it adds to the prompt is redacted at the model. Only middleware that
  swaps the model, such as `ModelFallbackMiddleware`, goes before it: text added
  after such a swap is not redacted.
- **Middleware with a model of its own is not covered.** `SummarizationMiddleware`
  sends its model the real conversation, and `AutoModeMiddleware` and
  `LLMToolEmulator` send theirs the real tool arguments.
- **Images, audio and files go through as they are**, and so do the URLs that
  point to them. Text files sent as text are redacted.
- **Tool definitions are not redacted**: names, descriptions and schemas.
- **State, checkpoints and traces hold the real values.** They are yours, but if
  LangSmith tracing is on, the state goes there too. Set `LANGSMITH_HIDE_INPUTS`
  and `LANGSMITH_HIDE_OUTPUTS`, or redact it with an anonymizer.
- **Reasoning keeps its placeholders**, in the state and in the stream. Providers
  reject signed reasoning that comes back changed.
- **Any tool can receive a restored value.** The model decides which placeholder
  goes into which call. When tools belong to different trust domains, use
  [`createAgentFlow`](#enforce-information-flow-across-agent-tools), or have a
  person approve the call.
- In Python, `astream_events` version 1 and 2 report the model's raw output,
  placeholders included.

## Ways to hide a value

Pick a `mode` depending on whether you still need to *reason* about the data
after it's hidden.

```js
redact('bob@corp.com', { mode: 'mask'  }); // 'b***@***'          (default)
redact('bob@corp.com', { mode: 'label' }); // '[REDACTED:email]'

const protectedOptions = { transformSecret: process.env.FLARE_REDACT_SECRET };
redact('bob@corp.com', { ...protectedOptions, mode: 'hash' });
// 'email_3baf4d28d7c88317a…' (HMAC-SHA-256 fingerprint)

redact('bob@corp.com', { ...protectedOptions, mode: 'pseudonym' });
// 'kqz@rwmp.dnu' (keyed, deterministic, keeps character classes)

redact('bob@corp.com', { ...protectedOptions, mode: 'surrogate' });
// 'user_93a78c61e204@example.invalid' (type-consistent synthetic value)
```

Protected deterministic modes require `transformSecret`; they never silently
fall back to a public unsalted fingerprint. `hash` is useful for correlation,
`pseudonym` retains the original character shape, and `surrogate` emits typed
synthetic values such as reserved-domain emails and Luhn-valid card numbers.
Use a separate secret per environment or correlation domain.

`pseudonym` is deliberately **not** described as format-preserving encryption.
It is non-reversible pseudonymization, not NIST FF1. The old `fpe` name remains
as a compatibility alias but is deprecated.

Or replace everything with one fixed string:

```js
redact(payload, { mask: '█' });
redact(payload, { mask: ({ detector }) => `<${detector.id}>` });
```

## Reversible redaction

When you need the originals back (the LLM case above, or handing data to a
system you don't trust and getting it back), use a vault. It swaps each secret
for a stable placeholder and remembers the mapping.

```js
import { createVault } from 'flare-redact';

const vault = createVault();
const safe = vault.redact('charge bob@corp.com on card 4242 4242 4242 4242');
// 'charge [FR_EMAIL_7f2ad4…] on card [FR_CREDIT_CARD_19be63…]'

vault.restore(safe);
// 'charge bob@corp.com on card 4242 4242 4242 4242'
```

The same value gets the same placeholder inside one vault, so references survive
the round trip. Default placeholders include 96 random bits instead of a global
sequence number. Human-readable `[EMAIL_1]` counters remain available through
`createVault({ placeholderStyle: 'readable' })` for trusted local workflows.

A value the vault holds is also hidden where no detector would recognise it.
After `password: hunter2xyz`, a later `I set it to hunter2xyz` gets the same
placeholder. The limits:

- It covers values of 8 characters or more, and of 6 or 7 when they are not all
  letters. Shorter ones would hit ordinary words.
- The match is exact. Another spelling, another case or an encoded copy is not
  found, and neither is the value inside a longer word, as in `hunter2xyz9`.
- Numbers and member names in objects and JSON stay as they are. So does a value
  that is a whole `role`, `type`, `status`, `tool_choice` or `truncation`, so a
  password `assistant` does not break a chat request.
- A value with quotes, backslashes or line breaks is found in a string that is
  one JSON document, not in JSON Lines or in JSON quoted inside other text.

To keep placeholders the same across vaults, pass a secret as
`placeholderKey`. Each placeholder is then an HMAC of the value, so a
conversation you redact again on every turn of an agent produces the same text
each time, which keeps an LLM provider's prompt cache working. Each vault still
restores only the values it redacted itself:

```ts
const key = process.env.FLARE_PLACEHOLDER_KEY; // a long random secret
createVault({ placeholderKey: key }).redact('mail ada@example.com');
// 'mail [FR_EMAIL_3c91…]', the same from every vault with this key
```

The gateway does this by default, with one key per caller credential.

When a string being restored is a JSON object or array, such as tool-call
arguments or JSON-mode output, each original goes back JSON-escaped. The text
stays valid JSON with the same structure, whatever quotes, backslashes or
control characters the original holds. Any other string gets the original back
exactly as it was.

The mapping is as sensitive as the original data. Encrypt it before persistence:

```js
import { sealVault, openVault, restore } from 'flare-redact';

const encrypted = await sealVault(vault, process.env.FLARE_REDACT_VAULT_PASSWORD);
await fs.writeFile('session.vault.json', JSON.stringify(encrypted), { mode: 0o600 });

const entries = await openVault(encrypted, process.env.FLARE_REDACT_VAULT_PASSWORD);
restore(safe, new Map(entries));
```

Sealed vaults use PBKDF2-SHA-256 with a fresh salt and AES-256-GCM with a fresh
nonce. Wrong passwords and modified files fail closed.

From the CLI, `--vault` and `--restore` use encrypted files by default. Passwords
come from `FLARE_REDACT_VAULT_PASSWORD` (or the variable named by
`--vault-password-env`) so they do not appear in shell history:

```bash
export FLARE_REDACT_VAULT_PASSWORD='use-a-secret-manager-in-production'
flare-redact --vault session.vault.json < input.txt > safe.txt
flare-redact --restore session.vault.json < safe.txt > restored.txt
```

## Free-text PII without a model

Masking models published on Hugging Face, such as OpenAI's privacy-filter, find
people, addresses and dates in prose. They also mean a model download, a runtime
and a slow CPU path. `entities` gets close to what they do with no model at all:
cue phrases in the 24 library languages ("my name is", "ich heiße", "меня зовут",
"我叫"), name lists, address, phone and date shapes, context scoring, and later
mentions of a name already found ("Alice Johnson ... Alice said").

```js
import { redact, recognizeEntities } from 'flare-redact';

redact(
  'Hi, my name is Alice Johnson and I live at 221B Baker Street, London NW1 6XE. Call me at 415-555-0132.',
  { enable: ['entities'] },
);
// 'Hi, my name is [REDACTED PERSON] and I live at [REDACTED ADDRESS]. Call me at [REDACTED PHONE].'

redact('我的名字是李华，住在北京市朝阳区建国路88号。', { enable: ['entities'] });
// '我的名字是[REDACTED PERSON]，住在[REDACTED ADDRESS]。'

recognizeEntities('Patient: Maria García, DOB: 03/04/1985, MRN 00482913.');
// private_person 'Maria García' (0.99), private_date '03/04/1985' (0.95),
// account_number '00482913' (0.86)
```

| Label | Finds |
|---|---|
| `private_person` | names after introductions, form labels, titles, greetings, sign-offs and email headers, plus known names in running text |
| `private_address` | street addresses in Latin, Cyrillic, Chinese, Japanese and Korean formats, PO boxes, postcode lines |
| `private_phone` | numbers after a phone cue, international numbers, North American numbers |
| `private_date` | birth dates and dates tied to a person (admission, discharge, appointment) |
| `account_number` | customer, policy, passport, patient, employee and other IDs that only their label identifies |
| `private_handle` | `@handles` and usernames |
| `private_url` | profile links, and URLs whose query carries an email, name or token |
| `secret` | passwords, PINs and one-time codes written in a sentence |

The labels are the privacy-filter ones, so the outputs can be compared or swapped.
They are ordinary detectors: `disable: ['private_url']` drops one,
`entities: { labels: ['private_person'], minConfidence: 0.7, propagate: false }`
tunes the recogniser, and vaults, `surrogate` mode, streams, the CLI
(`--enable entities`) and the gateway all take them. `createEntityRecognizer()`
from `flare-redact/entities` returns the same recogniser as a `semanticProvider`.

On the hand-labelled corpus in [`bench/entities-cases.json`](../bench/entities-cases.json)
(`npm run benchmark:entities`), the holdout of 57 lines was written after tuning
stopped. On its first run the regex detectors alone, with every PII detector
switched on, reached 35.1% F1 and left 67.4% of the PII characters visible. With
`entities` it reached 84.1% F1 with 12.0% left visible and 1.4% of the clean text
masked. The corpus is small and synthetic, so read it as a regression signal and
not as a comparison with published model scores. A trained model still does
better on names with no cue and no match in the name lists, on unusual address
formats and on languages outside the 24. When you need that, plug one in through
`semanticProvider`.

## Contextual and model-assisted PII

Structured identifiers and credentials are best handled by deterministic rules
and checksum validators. Names and addresses need context, so three conservative
detectors are opt-in:

```js
const findings = scan(
  'Customer name: Alice Example; address: 120 Cedar Street; DOB: 1990-04-23',
  { enable: ['contextual'] },
);

// person_name, street_address, date_of_birth
// each finding includes risk, confidence, and the exact sensitive span
```

For broader multilingual free-text PII, connect a local model without coupling
the zero-dependency core to one ML runtime:

```js
const policy = {
  semanticProvider: {
    async detect(text) {
      return [{
        detector: 'person_model', label: 'Person',
        why: 'Local multilingual NER result.',
        start: 12, end: 25, confidence: 0.94, risk: 'high',
      }];
    },
  },
  minConfidence: 0.8,
};

const safe = await redactAsync(input, policy);
```

Semantic and deterministic spans enter the same overlap arbitration. Higher-risk,
higher-priority, and better-validated findings win instead of whichever regular
expression happens to run first.

## Learned confidence, fewer false positives

Generic, format-agnostic detectors such as `high_entropy` catch unknown-format
keys, but they also fire on benign high-entropy strings: UUIDs, git SHAs, digests,
object ids, and slugs. `refineConfidence` runs a small learned classifier over
each match to tell real secrets from look-alikes, then nudges the confidence
score. Pair it with `minConfidence` to drop the noise.

```js
const noisy = 'id 9fceb02d0ae598e95dc970b74767f19372d61af8 tok Zx9Kq2Lm7Pv4Rt6Wy8Bn3Cf5Hj1Dg0As7Uv';

scan(noisy, { enable: ['high_entropy'] });
// git SHA and the unknown-format token both flagged at a flat 60%

scan(noisy, { enable: ['high_entropy'], refineConfidence: true, minConfidence: 0.5 });
// the SHA is gone; the token survives (refined up to 80%)
```

The classifier is logistic regression over cheap character features (entropy,
character-class mix, structure, and nearby labels like `api_key=` or `commit`).
It is trained offline by [`scripts/train-confidence-model.mjs`](../scripts/train-confidence-model.mjs)
and shipped as fixed weights, so the runtime stays zero-dependency, synchronous,
and deterministic: no model download, no native add-on, safe on edge and in the
browser. Only detectors marked `refine` are touched; checksum-validated ones
(cards, IBANs, national ids) are always left alone.

Score a string yourself from `flare-redact` or the `flare-redact/ml` subpath:

```js
import { secretProbability } from 'flare-redact/ml';

secretProbability('Zx9Kq2Lm7Pv4Rt6Wy8Bn3Cf5Hj1Dg0As7Uv', 'authorization: Bearer …'); // ~1.00
secretProbability('9fceb02d0ae598e95dc970b74767f19372d61af8', 'commit …'); // ~0.00
```

## Build a private chat app

If you're building a chat interface (over your own local model or any API), a
**session** is the drop-in layer. One session holds one vault, so a value keeps
the same placeholder across every turn: mask the user's message on the way in,
restore the model's reply on the way out. It's model-agnostic and synchronous.
Run `npm run benchmark` on your own target runtime instead of relying on a
hardware-independent latency claim.

```js
import { createSession } from 'flare-redact';

const session = createSession({ enable: ['pii'] });

// on the way in, the model only ever sees placeholders
const prompt = session.redact(userMessage);
const reply = await myModel.generate(prompt);

// on the way out, the user sees the real values back
show(session.restore(reply));
```

Streaming? Restore token by token, even when a placeholder is split across chunks:

```js
const out = session.stream();
for await (const chunk of modelStream) process(out.push(chunk.text));
process(out.flush());
```

`session.redactMessages([{ role, content }])` masks a whole chat array at once,
including nested tool calls, and `session.reset()` starts a fresh conversation.
Detected original values stay local while your app keeps a reversible reference.

## Enforce information flow across agent tools

Tool-scoped vaults stop one class of attack, but a production agent often needs
finer control: a database credential may be valid for `postgres.execute`, yet
only in `args.connectionString`, only when it came from configuration, and at
most once. **FlareFlow** makes that declassification policy executable outside
the model.

```js
import { createAgentFlow } from 'flare-redact/agent';

const flow = createAgentFlow({
  sinks: {
    'postgres.execute': {
      capabilities: [{
        id: 'database-credential',
        sources: ['config'],
        detectors: ['url_credentials'],
        paths: ['/args/connectionString'],
        maxUses: 1,
      }],
      budget: { maxUniqueValues: 1, maxBytes: 512 },
    },
    'http.fetch': { capabilities: [] },
  },
});

const safe = flow.protectForModel('config', {
  connection: 'postgres://admin:password@db.internal/prod',
});
// The model sees [FR_FLOW_<128 random bits>]db.internal/prod, never credentials.

// Resolve names through your own registry. Never trust the model's label.
const tool = toolRegistry.resolve(modelCall.name);
const localCall = flow.authorizeForSink(tool.id, modelCall.arguments);
await tool.execute(localCall);
```

Every token carries runtime provenance: source and detector. Authorization also
checks the resolved sink, its exact JSON Pointer path, per-capability use count,
and cumulative sink-wide use, unique-value, and UTF-8 byte budgets. One failed
occurrence blocks the whole call without restoring anything or consuming a
budget. Forged, expired, cross-flow, and object-key tokens fail closed.

`inspectForSink()` preflights without restoring, `snapshot()` returns bounded
value-free audit state, `revokeSource()` invalidates one source, and
`restoreForApp()` is reserved for the trusted final application boundary. The
implementation preserves cyclic/shared graphs, rejects same-flow re-entrancy
during audit delivery, and never asks the model whether the flow is safe.

Read the normative [FlareFlow 1 specification](../spec/FLAREFLOW.md), run the
[reproducible 700-attack / 300-utility benchmark](../bench/agent-flow-cases.json),
read the [technical preprint](../paper/flareflow-preprint.md), or start the
[runnable example](../examples/flareflow-agent). The benchmark tests exact
placeholder restoration; it is deliberately not presented as a general
prompt-injection benchmark.

The same operator-owned policy is available through the sidecar's `/v1/flows`
API, with standard-library clients for Python and Go. That makes FlareFlow usable
from any language that can send JSON over HTTP.

### NeMo Guardrails interoperability

NeMo Guardrails IORails validates model-produced tool names and arguments; the
application remains responsible for execution. Resolve the validated name
through an application-owned registry and call `authorizeForSink()` immediately
before execution. FlareFlow then adds source, detector, sink, exact JSON path,
and cumulative-budget checks to the existing tool allowlist and schema checks.

The [tested, no-network example](../examples/nemo-guardrails-flareflow) proves both
an unauthorized HTTP exfiltration denial and an approved database restoration.
The [integration guide](https://flare-collection.github.io/flare-redact/guides/nemo-guardrails-flareflow/)
documents the live application boundary and limitations.

NVIDIA and the NVIDIA logo are trademarks and/or registered trademarks of
NVIDIA Corporation. NeMo Guardrails is referenced only for interoperability.
Flare Redact is independent and is not affiliated with, sponsored by, or
endorsed by NVIDIA.

## Protect tool calls and MCP loops

An agent loop has two directions: model-produced arguments need their local
values restored before a tool executes, while tool results need new secrets
masked before they enter model context. Use a separate vault for each tool or
trust domain so a prompt-injected model cannot move one tool's placeholder into
another tool's arguments and recover the original:

```js
import { createScopedToolBoundary } from 'flare-redact/tool';

const boundary = createScopedToolBoundary();

const result = await database.query('select connection_uri from services');
const safeResult = boundary.redactForModel('database', result);
const modelCall = await model.generateToolCall(safeResult);

// Use a runtime-owned tool/trust-domain name, never a model-supplied scope.
const acceptedTool = toolRegistry.resolve(modelCall.name);
const localCall = boundary.restoreForTool(acceptedTool.scope, modelCall);
await executeTool(localCall);
```

Only placeholders minted inside `acceptedTool.scope` are restored. Unknown and
cross-scope placeholders stay opaque. `restoreForApp()` can restore every scope
only at the final trusted application boundary, and `reset(scope?)` clears one
scope or the whole conversation. Scope count is bounded by default.

> **Legacy warning:** `createToolBoundary()` remains backward compatible for a
> single tool or single trust domain, but `restoreForTool()` restores *any*
> placeholder known to that boundary. Do not share one legacy boundary across
> mutually untrusted tools. Prefer `createScopedToolBoundary()` for new agent
> and MCP integrations.

For safe logging without reversibility, use `redactToolCall()`,
`redactToolResult()`, or `redactMcpMessage()` from the same entry point.

## Your own words

Detectors can't know your product codenames, project names, or internal jargon,
so hand them a list. `terms` catches exactly the words you name (any language,
longest match first, word-boundary safe), one-way or reversibly.

```js
// one-way, with your own replacement text
redact('Launch Project Zeus with Falcon', {
  terms: { 'Project Zeus': '[CLASSIFIED]', 'Falcon': '[CLASSIFIED]' },
});
// → 'Launch [CLASSIFIED] with [CLASSIFIED]'

// reversible: send to a model, get it back
const vault = createVault({ terms: ['Project Zeus'] });
const safe = vault.redact('ship Project Zeus');   // 'ship [FR_CUSTOM_TERM_a17c…]'
vault.restore(safe);                               // 'ship Project Zeus'
```

The same works from the CLI, including a full round-trip: mask, send the safe
text anywhere, then restore what comes back:

```bash
# add words inline or from a file, and write an encrypted vault
export FLARE_REDACT_VAULT_PASSWORD='read-this-from-your-secret-manager'
flare-redact --term "Project Zeus" --terms codenames.txt --vault map.json < in > safe

# later, restore the originals from that map
flare-redact --restore map.json < safe > original
```

## See what leaks, and why

`scan()` finds secrets without changing the input, explains every hit in plain
English, and reports one-based line/column locations, without returning the raw
secret by default.

```js
import { scan } from 'flare-redact';

scan('deploy with password=hunter2 and AKIAIOSFODNN7EXAMPLE');
// →
// [
//   { detector: 'generic_assignment', label: 'Assigned secret',
//     why: 'A value assigned to a sensitive-looking field name…', start: 12, … },
//   { detector: 'aws_access_key', label: 'AWS access key ID',
//     why: 'Pairs with a secret key to control cloud resources and billing.', start: 33, … },
// ]
```

Trusted diagnostics can request the original span with
`scan(input, { includeValues: true })`. Never enable that option for logs, CI
reports, analytics, or error tracking.

Need just the shape of it?

```js
import { isClean, summary } from 'flare-redact';

isClean(payload);   // → false
summary(payload);   // → { total: 3, byDetector: { email: 1, github_token: 1, sensitive_key: 1 } }
```

## Measure before you enforce

Turning redaction on in production is a leap of faith: nobody knows how many
log lines carry an email, which detector fires most, or whether a field the
team needs would be masked. Shadow mode counts what a policy would redact while
the data passes through unchanged, so the decision rests on numbers. It never
keeps a matched value.

```bash
FLARE_REDACT_MODE=shadow node --import flare-redact/register app.js
```

```
[flare-redact shadow] 2184 findings in 1940 of 52310 values (3.7%) since 2026-11-23T09:00:00.000Z
  email                    1602
  jwt                      410
  sensitive_key            172
  top fields:
    user.email             1544
    headers.authorization  410
```

`FLARE_REDACT_MODE` is `enforce` (the default), `shadow` (count only) or
`audit` (redact and count). The report goes to stderr when the process exits,
and every `FLARE_REDACT_REPORT_EVERY` seconds when that is set. An unknown mode
stops the process at startup, like an unknown preset.

In code, an audit observes any value and can feed OpenTelemetry, so the counts
land on the dashboards you already have:

```js
import { createAudit, shadowConsole } from 'flare-redact/audit';

const audit = createAudit({ preset: 'gdpr', meter: metrics.getMeter('app') });
audit.observe(webhookBody, 'webhook');     // returned unchanged, counted
audit.redact(event, 'events');             // enforced, still counted
shadowConsole(audit);                      // count console output
audit.report();                            // { total, byDetector, byRisk, bySource, byPath }
```

The meter gets `flare_redact.findings` (by detector, risk and source) and
`flare_redact.scanned` (by source). Field paths fold array indices, so
`users[3].email` and `users[7].email` count as `users[].email`, and at most 500
distinct paths are kept. Python has the same `Audit` and a logging filter:

```python
from flare_redact.audit import Audit, AuditFilter

logging.getLogger().addFilter(AuditFilter(Audit(preset="gdpr")))   # enforce=True to redact too
```

## Guard your logger in one line

`wrapConsole` patches every `console` method that prints data (`log`, `info`,
`warn`, `error`, `debug`, `trace`, `dir`, `dirxml`, `table`, `assert`, `group`,
`groupCollapsed` and `timeLog`) so every argument is redacted on the way out, and
hands you a function to undo it. Timer and counter labels (`time`, `count`) are
left as they are, since they name the timer.

```js
import { wrapConsole } from 'flare-redact';

const restore = wrapConsole();
console.log('session', { user: 'bob@x.io', token: 'ghp_…' });
// session { user: 'b***@***', token: 'ghp_***' }
restore();
```

Or with no code change at all: `node --import flare-redact/register app.js`
(see [No code change at all](#no-code-change-at-all)).

Prefer to be explicit? Bind your options once and reuse it:

```js
import { createRedactor } from 'flare-redact';

const safe = createRedactor({ enable: ['high_entropy'] });
logger.info(safe.redact({ event: 'checkout', user }));
```

## One policy, everywhere

Define what "sensitive" means once, and apply it at every layer: your app, your
logger, your HTTP boundary, your LLM calls. Every adapter takes the same options
object, so a secret is masked the same way across the whole system.

```js
import { definePolicy } from 'flare-redact';
const policy = { enable: ['high_entropy'], allow: ['status@acme.com'] };
```

**pino**: reads the values, not a list of field paths you have to maintain:

```js
import pino from 'pino';
import { pinoRedact } from 'flare-redact/pino';

const log = pino(pinoRedact(policy));
log.info({ user: 'bob@corp.com' }); // → {"user":"b***@***"}
log.info('dsn %s', process.env.DATABASE_URL); // the message and its arguments too
```

It covers the merging object, the message and its printf arguments, an Error
logged on its own, and `child()` bindings. If you build pino's options
yourself, spread the result in: `pino({ ...pinoRedact(policy), level: 'debug' })`.

**winston**: a format that redacts every field, symbol metadata left intact:

```js
import winston from 'winston';
import { winstonRedact } from 'flare-redact/winston';

winston.format.combine(winston.format(winstonRedact(policy))(), winston.format.json());
```

It also redacts what `format.splat()` and `format.errors()` read, so it can sit
before or after them.

**HTTP**: a safe-to-log snapshot of a request; the live request is untouched.
The URL string, query object, params, headers, and body are all sanitized:

```js
import { httpRedactor } from 'flare-redact/http';

app.use(httpRedactor(policy));
app.use((req, _res, next) => { logger.info(req.redacted()); next(); });
// Authorization and Cookie headers, and any secret in the body or query, are masked.
```

**Sentry**: events, breadcrumbs, transactions, spans and Sentry Logs are
redacted before they are sent:

```js
import * as Sentry from '@sentry/node';
import { sentryRedact } from 'flare-redact/sentry';

Sentry.init({ dsn: process.env.SENTRY_DSN, ...sentryRedact({ preset: 'gdpr' }) });
```

Messages, exception values, stack-frame variables and source lines, request
data, user fields, span names and log messages are redacted; cookies are masked
whole, whatever the options and wherever they sit. Sentry's own fields (event, trace, span and debug
ids, release, timestamps, the file and function of each stack frame) are kept
exactly, so events still group, link to their traces and resolve source maps
even with `preset: 'strict'`. A field is kept only where Sentry puts it and only
when its value looks like what belongs there, so a field of yours that happens
to be called `release`, or an email in an exception type, is still redacted.
Already have a `beforeSend`? Call `hooks.beforeSend(event)` from it.

Sentry 11 streams spans and warns about a `beforeSendTransaction` hook it no
longer calls. Leave it out there:

```js
Sentry.init({ dsn, ...sentryRedact({ preset: 'gdpr' }, { traceLifecycle: 'stream' }) });
```

Two things Sentry sends pass through no hook, so no hook can redact them: the
release-health session (it carries the user's id and IP address when
`sendDefaultPii` is on) and the trace header, which carries the name of the root
span. Keep personal data out of span names, as Sentry itself advises, and leave
`sendDefaultPii` off unless you need it.

**OpenTelemetry**: spans and log records are redacted before the exporter sees
them. Wrap the processor that exports:

```js
import { BatchSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { BatchLogRecordProcessor } from '@opentelemetry/sdk-logs';
import { RedactingSpanProcessor, RedactingLogRecordProcessor } from 'flare-redact/otel';

const spanProcessors = [new RedactingSpanProcessor(new BatchSpanProcessor(exporter), { preset: 'gdpr' })];
const logProcessors = [new RedactingLogRecordProcessor(new BatchLogRecordProcessor({ exporter: logExporter }), { preset: 'gdpr' })];
```

Span attributes, event attributes (the `exception` event too), link attributes
and the status message are redacted, and so are the body and attributes of a
log record. GenAI instrumentation puts prompts and completions in `gen_ai.*`
attributes, events and log bodies, so they are covered. Attributes are redacted
as one object, so the key counts: `db.password` and
`http.request.header.authorization` are masked whatever the value looks like.
To redact only some attributes, name them: `attributeKeys: ['gen_ai.*',
/^http\.request\.header\./]`; the status message and the log body are still
redacted. A dotted key is one key, so in `paths` it goes in brackets:
`paths: ['["enduser.id"]']`.

The processor hands the exporter a redacted copy and never writes to the span
or record the SDK holds. A processor registered next to it, rather than inside
it, still sees the original, so wrap every processor that exports. The package
imports nothing from OpenTelemetry. Checked with `@opentelemetry/sdk-trace-base`
2.12 and `@opentelemetry/sdk-logs` 0.223 and 3.2, through the OTLP JSON
serializer.

Three things are left as they are. Span names: OpenTelemetry asks for
low-cardinality names such as `GET /users/:id`, backends group by them, and a
masked name would split one operation into many, so put data in attributes
instead. The resource (`service.name`, `host.name`, `process.command_args`) and
the instrumentation scope, which are set once at start-up and shared by every
span: configure what goes into them there. Trace and span ids, timestamps and
status codes.

Same `policy` object flows into `flare-redact/llm`, `wrapConsole`, `createVault`,
and `redactStream` too.

## Database query logs

Query logging is turned on to debug a slow page and left on. ORMs log the SQL
and its bound parameters, and a parameter list is the hardest place to see a
secret: in `["ada@example.com", "hunter2"]` the password has no shape a
detector could recognise. `flare-redact/db` matches each placeholder and
literal to the column it is compared with or inserted into, so a value bound to
`password`, `token` or `api_key` is masked by name, and the rest is checked by
the usual detectors.

```
insert into "users" ("email", "password", "api_key") values ($1, $2, $3) -- params: ["ada@example.com","hunter2","k-7c1e0f2a9b"]
insert into "users" ("email", "password", "api_key") values ($1, $2, $3) -- params: ["a***@***","***","***"]
```

```js
import { prismaQueryLogger, drizzleLogger, typeormLogger, knexQueryLogger, sequelizeLogging } from 'flare-redact/db';

prisma.$on('query', prismaQueryLogger(logger.info));      // log: [{ emit: 'event', level: 'query' }]
drizzle(client, { logger: drizzleLogger() });
new DataSource({ ...config, logger: typeormLogger(new SimpleConsoleLogger()) });
knex.on('query', knexQueryLogger(logger.debug));
new Sequelize(url, { logging: sequelizeLogging(logger.debug) });   // logQueryParameters too
```

`redactQuery(sql, params)` does the same for any other client and returns
`{ sql, params }`; positional (`$1`, `?`) and named (`:name`, `@name`)
parameters are both understood. A column is found from `col = ?`,
`col IN (?, ?)`, a qualified `"t"."col"` and `INSERT INTO t (a, b) VALUES ...`
rows. Checked against Prisma 7, Drizzle on PGlite, TypeORM on sql.js, Knex on
better-sqlite3 and Sequelize on SQLite: none of them leaked an email, password
or API key into their logs.

## Streams

Pipe any log stream through it. Secrets may be split across chunks, and bounded
multiline PEM private keys are masked as one record. Unterminated private keys
fail closed instead of leaking their remaining bytes.

```js
import { redactStream } from 'flare-redact/stream';

process.stdin.pipe(redactStream()).pipe(process.stdout);
```

## Anonymize a dataset for staging

Point it at a JSON or CSV dump with `--mode surrogate` and you get deterministic,
typed synthetic values. The same input maps the same way in every row under one
key, so joins survive without calling the transformation encryption or anonymity.

```bash
export FLARE_REDACT_SECRET='read-this-from-your-secret-manager'
flare-redact --csv --mode surrogate < customers.csv > customers.safe.csv
```

```
Alice,alice@corp.com,4242 4242 4242 4242      Alice,user_93a78c61e204@example.invalid,7042 5270 7797 8927
Bob,bob@corp.com,5555 5555 5555 4444     →    Bob,user_441ae72c0901@example.invalid,0888 2706 6232 0274
Alice,alice@corp.com,4242 4242 4242 4242      Alice,user_93a78c61e204@example.invalid,7042 5270 7797 8927
```

`redactCsv(text, opts)` is available from `flare-redact/csv` for the same thing
in code.

## Clean test recordings and snapshots

Test suites write real traffic to disk and commit it: vcrpy and
pytest-recording cassettes, Polly.js and Playwright HAR files, Jest and Vitest
snapshots. A recording leaks where a log line does not: `X-Api-Key` and
`Set-Cookie` headers, opaque session cookies, `?access_token=` in a URL, and
bodies stored as JSON text, form text or base64. These hooks clean each of
them before the file is written, and leave everything a test matches on alone.

**pytest-recording and vcrpy.** Requests are masked the same way when they are
recorded and when they are matched, so playback still works with a token in the
query string. Gzip bodies are stored decompressed so they can be read and
cleaned; binary bodies are left as they are.

```python
import pytest
from flare_redact.recording import vcr_config as flare_vcr_config

@pytest.fixture(scope="module")
def vcr_config():
    return flare_vcr_config()          # or vcr.VCR(**flare_vcr_config())
```

**Polly.js.** Polly matches a replayed request by a hash it took of the live
request, so the recording on disk can be masked without breaking replay.

```js
import { pollyBeforePersist } from 'flare-redact/recording';

polly.server.any().on('beforePersist', pollyBeforePersist());
```

**Any HAR file** (devtools export, Playwright `recordHar`): clean it in place
before it is committed or attached to a ticket. Headers, cookies, query
parameters and bodies are masked; timings, status codes and every other field
stay as they were, and `Content-Length` and `size` are updated.

```bash
flare-redact --har < session.har > session.safe.har
python -m flare_redact --har < session.har > session.safe.har
```

`redactHar(har, opts)` and `redactHarEntry(entry, opts)` do the same in code;
the JavaScript and Python engines give the same output for the same file.

**Vitest and Jest snapshots.** The serializer takes over only values that need
masking and hands the masked copy back to the usual printer, so clean snapshots
do not change.

```js
// vitest.config.js
export default { test: { snapshotSerializers: ['flare-redact/snapshot'] } };
```

Jest cannot `require` an ES module before Node 24.9, so with Jest register it
from a setup file (`setupFilesAfterEnv: ['<rootDir>/jest.setup.mjs']`, run with
`NODE_OPTIONS=--experimental-vm-modules`):

```js
// jest.setup.mjs
import { expect } from '@jest/globals';
import serializer from 'flare-redact/snapshot';

expect.addSnapshotSerializer(serializer);
```

`createSnapshotSerializer(opts)` builds one with your own options, for example
`{ mode: 'label' }` for `[REDACTED:email]` in place of a mask.

## Clean data frames and SQL tables

Data on its way to a notebook, a parquet file, a feature store or a model often
passes through pandas, Polars or DuckDB. The Python SDK cleans text columns
where the data already is. None of the three libraries is a dependency; each is
imported only when you use it.

```python
import flare_redact.frames as frames

safe = frames.redact_frame(df)                          # pandas or Polars, lazy frames too
safe = frames.redact_frame(df, columns=["note"], mode="label")
frames.scan_frame(df)
# {'total': 5, 'columns': {'note': {'rows': 2, 'by_detector': {'email': 1, 'github_token': 1}},
#                          'password': {'rows': 3, 'by_detector': {'sensitive_key': 3}}}}
```

`frames.register()` adds a `.flare` namespace to pandas (`DataFrame`, `Series`)
and Polars (`DataFrame`, `LazyFrame`, `Series`, `Expr`):

```python
frames.register()
df.flare.redact()
df.with_columns(pl.col("note").flare.redact())          # inside a Polars query
```

In DuckDB the same rules are SQL functions:

```python
frames.register_duckdb(con)
con.sql("""
    SELECT redact(note), redact_field('password', pw), redact_is_clean(note)
    FROM tickets
""")
```

A column is treated like a field, so a column named `password` or `api_key` is
masked whole, as a dictionary key with that name would be. Each distinct value
is redacted once (1M pandas or Polars rows with 2,000 distinct values take
under 0.2 s), and with `mode="hash"`, `"pseudonym"` or `"surrogate"` the same
value maps the same way everywhere, so joins keep working. `scan_frame` returns
counts only, never values, so its report is safe to log.

## Guard what leaves your app

Stop PII from reaching an analytics, telemetry, or webhook endpoint: wrap
`fetch` and name the hosts you don't trust with the real data. Every other
request goes through untouched, so your real API calls are never altered.

```js
import { wrapFetch } from 'flare-redact/fetch';

const fetch = wrapFetch(globalThis.fetch, { hosts: ['api.segment.io', 'telemetry.vendor.com'] });
// bodies sent to those hosts are redacted; everything else is left alone
```

## Mask session replays

Session replay tools record what users see and type. Their built-in choices are
to mask every character, which makes replays hard to use, or to mask only the
elements a CSS selector names, which misses the email typed into a search box
and the API key pasted into a support form. `flare-redact/replay` masks what is
sensitive and keeps the rest readable.

```js
import { replayMaskFn, rrwebMasking } from 'flare-redact/replay';

// rrweb
rrweb.record({ emit, ...rrwebMasking() });

// Sentry Session Replay: maskAllText and maskAllInputs stay on (the default)
Sentry.replayIntegration({ maskFn: replayMaskFn() });

// PostHog
posthog.init(key, { session_recording: rrwebMasking() });
```

```
Please call me at +44 20 7946 0958 or mail ada@example.com
Please call me at *** ** **** **** or mail ***************
```

- Each masked character becomes `*` and spaces are kept, as rrweb's own masking
  does, so the replayed layout does not shift. `preserveLength: false` gives
  the usual masks (`a***@***`) or the chosen `mode` instead.
- A form field is masked whole when it is a password field, when its
  `autocomplete` names a password, one-time code or card number, or when its
  `name` or `id` is a credential name such as `password` or `api_key`. Anything
  else typed is masked where a detector finds something, and that holds for
  later keystrokes too, not only the first snapshot.
- Without detector options the `pii` group is on, so phone numbers count. Free
  text names and addresses are not caught by default; add
  `enable: ['pii', 'entities']`, or keep a selector-based mask on the parts of
  the page that show them.
- It runs in the browser with no Node built-ins: about 68 kB gzipped with every
  detector bundled. Repeated texts are cached.

Checked with rrweb 2.2, which Sentry and PostHog both record with. This makes
replays readable, so it only shows text the detectors consider clean; keep
`block` and `mask` selectors on screens that show sensitive data the detectors
cannot recognise, such as medical notes.

## Fail a build when a secret sneaks in

Stop it before the commit exists:

```bash
npx flare-redact init --hook   # writes .git/hooks/pre-commit
flare-redact --staged          # what the hook runs: only the lines being added
```

A hook that scanned whole files would block every commit touching a file with an
old finding, and people would learn to skip it. `--staged` reads the staged diff,
so a commit is stopped only for what it introduces, and each finding points at
its line in the staged file. Skip the check once with `git commit --no-verify`.

Already using [pre-commit](https://pre-commit.com)? Add the hook to
`.pre-commit-config.yaml` instead. It works in any repository, Node project or
not, as long as Node 20 or newer is on the PATH:

```yaml
repos:
  - repo: https://github.com/flare-collection/flare-redact
    rev: v1.18.2
    hooks:
      - id: flare-redact        # only the lines being added, like --staged
```

pre-commit builds the tagged release once and caches it. `flare-redact` reads
the staged diff, so `pre-commit run --all-files` finds nothing for it to check.
For that, and for pre-commit.ci, add `id: flare-redact-files`, which scans the
whole of each file pre-commit passes.

A scan leaves out assignments whose value is plainly code rather than a
secret: `token = process.env.TOKEN`, `password = os.getenv("DB_PASSWORD")`,
`secret = ${SECRET}`, `password: string`, `apiKey = config.apiKey`,
`token = getToken()`. It does not try to understand code. From the operator to
the end of the line there must be exactly one of those forms and nothing else
but closing punctuation or a comment. A default value, a second argument, a
string, a number, a `.env` style `DB_PASSWORD=value`: the finding stays, so
`process.env.PASSWORD || "hunter2"` and `config.get("db.password")` are both
reported. `--no-code-filter` turns it off. It applies to `--scan` and
`--staged` only: `redact()` keeps masking every such assignment, because
hiding too much in a log is safe and missing a secret is not.

On GitHub, the action does the setup and reports each finding on the pull
request:

```yaml
- uses: actions/checkout@v5
- uses: flare-collection/flare-redact@v1
  with:
    exclude: package-lock.json
```

Each finding becomes an annotation at its line, the job summary gets a table of
detectors and locations, and the step fails. Values are never printed. The
action runs the npm release that matches the tag you pin (`@v1` follows the
latest 1.x), on the runner, with Node 20 or newer (it installs Node 24 when the
runner has none).

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | Files or directories to scan, separated by spaces or new lines |
| `preset` | | `logs`, `llm`, `gdpr` or `strict` |
| `exclude` | | Globs to skip, separated by spaces or new lines |
| `args` | | More scan flags, such as `--min-confidence 0.9` or `--enable phone` |
| `fail-on-findings` | `true` | Fail the step when anything is found |
| `annotate` | `true` | Annotate each finding on the pull request |
| `upload-sarif` | `false` | Send the SARIF report to GitHub code scanning |
| `sarif-file` | runner temp | Where to write the SARIF report |
| `version` | the pinned release | Another npm version, or a packed `.tgz` |

Outputs are `findings` (the count) and `sarif-file`. To see findings in the
repository's Security tab, give the job `permissions: { contents: read,
security-events: write }` and set `upload-sarif: true`; you may then want
`annotate: false` to avoid seeing each finding twice.

Anywhere else, use `scan` from code, or `--scan` from the CLI (which exits
non-zero on a hit). File scans report `file:line:column`, while machine-readable JSON and SARIF
reports never echo the matched secret value:

```yaml
- uses: actions/checkout@v5
- uses: actions/setup-node@v5
  with:
    node-version: 24
- name: Scan project text files
  run: npx --yes --package flare-redact@1.18.2 flare-redact --scan . --exclude package-lock.json
```

The scan runs on the GitHub runner, reports safe file and source locations, and
fails without sending repository contents to an external scanning service. A
copy-ready workflow lives in [`examples/github-secret-scan`](../examples/github-secret-scan).
Recursive scans do not follow symlinks and skip binary files, files over 1 MiB,
and `.git`, `.hg`, `.svn`, `node_modules`, and `vendor` directories by default.
Use repeatable `--exclude` globs, `--max-file-size`, or
`--no-default-excludes` to change that policy.
Exclude globs support `*`, `?`, and `**`; a pattern without `/` matches that
basename at any depth.

```bash
flare-redact --scan --format json .env app.log > flare-redact.json
flare-redact --sarif .env app.log > flare-redact.sarif
```

## CLI

```bash
npm install -g flare-redact
```

```bash
tail -f app.log | flare-redact               # stream redacted logs
FLARE_REDACT_SECRET=… flare-redact --json --mode hash < event.json
FLARE_REDACT_SECRET=… flare-redact --csv --mode surrogate < dump.csv
flare-redact --scan config.env               # list findings + why (exit 1 if any)
flare-redact --scan .                        # recursively scan a project
flare-redact --scan . --exclude 'test/**' --max-file-size 2mb
flare-redact --staged                        # only the lines the next commit adds
flare-redact --scan --format json .env app.log # safe machine-readable report
flare-redact --sarif .env > results.sarif    # GitHub code-scanning report
flare-redact --summary --json < event.json   # counts per detector
flare-redact --enable high_entropy < app.log # also catch unknown-format keys
flare-redact --scan --min-confidence 0.9 .env  # only high-confidence findings
flare-redact --enable high_entropy --refine-confidence --min-confidence 0.5 < app.log # drop UUID/SHA noise
flare-redact --list                          # show every detector
flare-redact gateway --upstream https://api.openai.com  # run the sidecar proxy
```

### Ask it

A flag list tells you a flag exists and nothing about when to reach for it, so
the CLI explains itself:

```bash
flare-redact help                # the summary
flare-redact help topics         # everything it can explain
flare-redact help modes          # one topic, in depth
flare-redact help email          # one detector: what it finds, and why
flare-redact gateway help        # the sidecar's own flags
```

The topics are `detectors`, `modes`, `vault`, `scan`, `files`, `gateway`,
`library`, `sdks`, `env` and `exit-codes`. Any detector id works as a topic too,
and a name that matches nothing suggests the nearest one rather than just
failing.

## What it catches

On by default:

| Detector | Finds |
|---|---|
| `private_key` | PEM private key blocks (RSA/EC/OpenSSH/PGP) |
| `aws_access_key` | AWS access key IDs (`AKIA…`, `ASIA…`) |
| `aws_secret_key` | AWS secret access keys in assignments (`aws_secret_access_key=…`, `"secretAccessKey": …`) |
| `github_token` | GitHub PATs and OAuth tokens (`ghp_…`, `github_pat_…`) |
| `gitlab_token` | GitLab access, deploy, runner, pipeline trigger and CI job tokens (`glpat-…`, `gldt-…`, `glrt-…`), including routable tokens |
| `slack_token` | Slack tokens (`xoxb-…`) |
| `stripe_key` | Stripe secret / restricted keys (`sk_live_…`, `rk_…`) |
| `anthropic_key` | Anthropic API keys (`sk-ant-…`) |
| `openai_key` | OpenAI API keys (`sk-…`) |
| `google_api_key` | Google API keys (`AIza…`) |
| `sendgrid_key` | SendGrid API keys (`SG.…`) |
| `twilio_key` | Twilio SIDs / keys (`AC…`, `SK…`) |
| `npm_token` | npm tokens (`npm_…`) |
| `jwt` | JSON Web Tokens |
| `bearer_token` | `Authorization: Bearer …` |
| `basic_auth` | `Authorization: Basic …` |
| `authorization_scheme` | `Authorization: ApiKey …`, `Token …`, `SSWS …` and other key schemes |
| `url_credentials` | passwords inside connection strings |
| `cookie_header` | `Cookie:` and `Set-Cookie:` values, masked whole |
| `generic_assignment` | `password=`, `api_key: …`, `secret=…` (any language) |
| `email` | email addresses |
| `obfuscated_email` | bracket-obfuscated emails such as `name [at] host [dot] tld` |
| `credit_card` | card numbers (Luhn-validated) |
| `iban` | IBANs (mod-97 validated) |
| `openrouter_key` / `huggingface_token` / `groq_key` / `xai_key` / `perplexity_key` / `replicate_token` | more AI provider keys |
| `aws_bedrock_key` / `langsmith_key` / `pinecone_key` / `tavily_key` | AI platform keys: Amazon Bedrock (`ABSK…`), LangSmith (`lsv2_…`), Pinecone (`pcsk_…`), Tavily (`tvly-…`) |
| `discord_bot_token` / `discord_webhook` / `telegram_bot_token` / `slack_webhook` | chat tokens and webhook URLs |
| `shopify_token` / `square_token` / `stripe_webhook_secret` | commerce secrets |
| `digitalocean_token` / `azure_storage_key` / `vault_token` / `databricks_token` | cloud & infra secrets |
| `alibaba_access_key` / `google_oauth_secret` / `heroku_api_key` / `flyio_token` / `terraform_cloud_token` / `pulumi_token` / `planetscale_token` | more cloud, deploy and database credentials |
| `pypi_token` / `rubygems_key` / `dockerhub_token` / `jfrog_token` | package and image registry tokens that can publish releases |
| `onepassword_token` / `age_secret_key` | keys that unlock other secrets: 1Password service accounts (`ops_…`), age identities |
| `sentry_dsn` / `sentry_auth_token` / `new_relic_key` / `grafana_token` / `dynatrace_token` | observability secrets |
| `airtable_pat` / `postman_key` / `linear_key` / `figma_token` / `notion_token` / `atlassian_token` | SaaS workspace tokens |
| `doppler_token` / `supabase_key` / `netlify_token` / `mailgun_key` | platform API keys |
| `mailchimp_key` / `brevo_key` / `resend_key` | email and marketing API keys |
| `slack_app_token` / `twitter_bearer_token` / `meta_access_token` / `fcm_server_key` | app tokens: Slack app-level (`xapp-…`), X bearer, Meta Graph (`EAA…`), Firebase Cloud Messaging server keys |
| `langfuse_key` / `posthog_personal_key` / `neon_api_key` / `firecrawl_key` / `e2b_key` / `prefect_key` | AI, data and analytics platform keys (`sk-lf-…`, `phx_…`, `napi_…`, `fc-…`, `e2b_…`, `pnu_…`) |
| `plaid_token` / `braintree_token` / `shippo_token` / `flutterwave_key` / `duffel_token` | payment, shipping and travel API secrets |
| `mapbox_secret_token` / `contentful_token` / `hubspot_token` / `typeform_token` / `clickup_token` / `readme_key` / `frameio_token` | SaaS API tokens (`sk.eyJ…`, `CFPAT-…`, `pat-na1-…`, `tfp_…`, `pk_…`, `rdme_…`, `fio-u-…`) |
| `sonarqube_token` / `buildkite_token` / `azure_ad_client_secret` | CI and identity secrets: SonarQube (`squ_…`), Buildkite (`bkua_…`), Microsoft Entra client secrets |

Opt in with `enable`:

| Detector / tag | Finds |
|---|---|
| `high_entropy` | long random-looking tokens of *any* format (entropy-based) |
| `crypto` | Bitcoin, Ethereum & Nano (XNO) addresses, BIP39 seed phrases |
| `finance` | SWIFT/BIC, US ABA routing numbers |
| `vehicle` | VINs (checksum-validated) |
| `network` | IPs, MAC addresses, coordinates, internal URLs |
| `entities` | people, addresses, phones, personal dates, account numbers, handles, personal URLs and secrets in prose, without a model ([details](#free-text-pii-without-a-model)) |
| `phone` | E.164 and formatted national numbers (`+90 532 123 45 67`, `(555) 123-4567`, `0532 123 45 67`); digit-count validated, and a date or a count right after the number is left alone |

Plus object values whose **key name** is sensitive are masked regardless of
content. A key counts when it ends in a credential word (`db_password`,
`accessToken`, `aws_secret_access_key`, `SENTRY_DSN`, `x-api-key`, `set-cookie`)
or is one (`pin`, `otp`, `cvv`, `ssn`), in snake, camel, kebab or upper case and
in 24 languages. Names in `KEY` count when the word in front makes them a
credential: `DD_APP_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `license_key`,
`SECRET_KEY_BASE`. Look-alikes stay readable: `max_tokens`, `nextPageToken`,
`author`, `publicKey`, `secret_name`, `passport`, `primary_key`, `cache_key`,
`routing_key` (a topic in RabbitMQ; for PagerDuty add
`paths: ['**.routing_key']`). Check a name with
`isSensitiveKeyName('apiSecret')`; the rule is the same in all six engines
([spec](../spec/SPEC.md)).

## Multilingual secret vocabulary and IDs

Secrets like API keys and card numbers don't care what language your app is in.
Neither does this, but the word-based checks do, so words like *password*,
*secret*, and *token* are recognized as assignments and as object keys in all
**24 languages** below:

| | | |
|---|---|---|
| 🇬🇧 English `password` | 🇨🇳 Chinese `密码` | 🇮🇳 Hindi `पासवर्ड` |
| 🇪🇸 Spanish `contraseña` | 🇸🇦 Arabic `كلمة المرور` | 🇫🇷 French `mot de passe` |
| 🇵🇹 Portuguese `senha` | 🇷🇺 Russian `пароль` | 🇯🇵 Japanese `パスワード` |
| 🇩🇪 German `passwort` | 🇰🇷 Korean `비밀번호` | 🇹🇷 Turkish `şifre` |
| 🇮🇹 Italian `segreto` | 🇮🇷 Persian `رمز عبور` | 🇵🇱 Polish `hasło` |
| 🇺🇦 Ukrainian `пароль` | 🇳🇱 Dutch `wachtwoord` | 🇻🇳 Vietnamese `mật khẩu` |
| 🇮🇩 Indonesian `kata sandi` | 🇹🇭 Thai `รหัสผ่าน` | 🇬🇷 Greek `κωδικός` |
| 🇮🇱 Hebrew `סיסמה` | 🇦🇿 Azerbaijani `şifrə` | 🇷🇴 Romanian `parolă` |

National IDs are opt-in and **validated by their checksum or, where none exists,
their allocation rules** (the UK NINO), so a random run of digits is never
mistaken for one. Enable a whole group or a single country by tag:

```js
redact(text, { enable: ['pii'] });        // every national ID below
redact(text, { enable: ['tr', 'de'] });   // just Turkish and German
```

| Detector | Country | Validated by |
|---|---|---|
| `iban` | 🌐 international *(on by default)* | ISO 13616 mod-97 |
| `tr_tckn` | 🇹🇷 Turkey | TCKN checksum |
| `de_tax_id` | 🇩🇪 Germany | ISO 7064 mod-11,10 |
| `es_dni` | 🇪🇸 Spain (DNI/NIE) | control letter mod-23 |
| `it_codice_fiscale` | 🇮🇹 Italy | odd/even table |
| `br_cpf` | 🇧🇷 Brazil | two mod-11 digits |
| `nl_bsn` | 🇳🇱 Netherlands | 11-test |
| `pl_pesel` | 🇵🇱 Poland | weighted mod-10 |
| `ca_sin` | 🇨🇦 Canada | Luhn |
| `us_ssn` | 🇺🇸 United States | issued-range rules |
| `uk_nhs` | 🇬🇧 United Kingdom (NHS) | weighted mod-11 |
| `fr_nir` | 🇫🇷 France (NIR) | INSEE mod-97 key |
| `in_aadhaar` | 🇮🇳 India (Aadhaar) | Verhoeff |
| `au_tfn` | 🇦🇺 Australia (TFN) | weighted mod-11 |
| `cn_resident_id` | 🇨🇳 China | ISO 7064 mod-11,2 |
| `jp_my_number` | 🇯🇵 Japan (My Number) | weighted mod-11 |
| `ro_cnp` | 🇷🇴 Romania (CNP) | weighted mod-11 and birth date |
| `se_personnummer` | 🇸🇪 Sweden (personnummer, samordningsnummer) | Luhn and birth date |
| `fi_hetu` | 🇫🇮 Finland (HETU) | mod-31 check character |
| `no_fodselsnummer` | 🇳🇴 Norway (fødselsnummer, D- and H-numbers) | two mod-11 digits |
| `be_national_number` | 🇧🇪 Belgium (national number, BIS) | 97 minus mod-97 |
| `pt_nif` | 🇵🇹 Portugal (NIF of a person) | weighted mod-11 |
| `za_id` | 🇿🇦 South Africa | Luhn and birth date |
| `mx_curp` | 🇲🇽 Mexico (CURP) | weighted mod-10, state code |
| `cl_rut` | 🇨🇱 Chile (RUT / RUN) | mod-11, K for 10 |
| `ar_cuit` | 🇦🇷 Argentina (CUIL / CUIT of a person) | weighted mod-11 |
| `sg_nric` | 🇸🇬 Singapore (NRIC / FIN) | weighted mod-11 check letter |
| `il_teudat_zehut` | 🇮🇱 Israel (Teudat Zehut) | Luhn |
| `gr_amka` | 🇬🇷 Greece (AMKA) | Luhn and birth date |
| `uk_nino` | 🇬🇧 United Kingdom (National Insurance) | HMRC prefix and suffix rules (no checksum exists) |

Every algorithm has its own tests against known-valid and known-invalid numbers,
so enabling them won't turn your logs into a wall of `[REDACTED]`.

## Custom detectors & allowlists

Teach it your own secrets, and tell it what to leave alone:

```js
redact(text, {
  custom: [{
    id: 'internal_ticket',
    label: 'Internal ticket',
    why: 'Leaks internal issue-tracker IDs.',
    pattern: /\bACME-\d{4,6}\b/g,
    mask: () => '[TICKET]',
    default: true,
  }],
  allow: ['support@acme.com'],        // never redact these exact values
  redactKeys: ['ssn', 'dob'],         // extra sensitive object keys
});
```

## API

```ts
redact<T>(input: T, opts?): T                 // masked copy, same shape
redactAsync<T>(input: T, opts?): Promise<T>   // supports async local NER providers
scan(input, opts?): Finding[]                 // findings + why, input untouched
scanAsync(input, opts?): Promise<Finding[]>   // supports async local NER providers
isClean(input, opts?): boolean                // any secrets at all?
isCleanAsync(input, opts?): Promise<boolean>
summary(input, opts?): { total, byDetector, byRisk }
compilePolicy(opts)                            // pre-resolved reusable sync + async policy
createRedactor(opts) / definePolicy(opts)      // compatibility names for compilePolicy
wrapConsole(opts?, console?): () => void      // patch console.*, returns restore

createVault(opts?): Vault                      // reversible: redact / restore / entries
restore(input, vaultOrMap): T                  // put originals back
sealVault(vaultOrEntries, password): Promise<SealedVaultV1>
openVault(envelope, password): Promise<Array<[placeholder, original]>>

// adapters, each takes the same options object
pinoRedact(opts?)        // 'flare-redact/pino'    → { hooks, formatters } pino options
winstonRedact(opts?)     // 'flare-redact/winston' → a format transform
sentryRedact(opts?)      // 'flare-redact/sentry'  → { beforeSend, beforeSendTransaction, beforeSendSpan, beforeSendLog, beforeBreadcrumb }
redactSentryEvent(e, opts?) // 'flare-redact/sentry' → one redacted error event or transaction
new RedactingSpanProcessor(next, opts?)      // 'flare-redact/otel' → wraps an OpenTelemetry span processor
new RedactingLogRecordProcessor(next, opts?) // 'flare-redact/otel' → wraps a log record processor
redactSpan(span, opts?), redactLogRecord(record, opts?) // 'flare-redact/otel' → one span or record
// node --import flare-redact/register     → console.* redacted, preset from FLARE_REDACT_PRESET
redactHttp(req, opts?)   // 'flare-redact/http'    → safe-to-log request snapshot
redactUrl(url, opts?)    // 'flare-redact/http'    → sanitized absolute/relative URL
httpRedactor(opts?)      // 'flare-redact/http'    → Express/Connect middleware
redactCsv(text, opts?)   // 'flare-redact/csv'     → anonymize a CSV dataset
redactHar(har, opts?)    // 'flare-redact/recording' → clean a HAR file (also redactHarEntry)
pollyBeforePersist(opts?) // 'flare-redact/recording' → Polly.js beforePersist handler
createSnapshotSerializer(opts?) // 'flare-redact/snapshot' → Vitest/Jest snapshot serializer
redactQuery(sql, params?, opts?) // 'flare-redact/db' → SQL and bound parameters, masked by column
// also from 'flare-redact/db': prismaQueryLogger, drizzleLogger, typeormLogger, knexQueryLogger, sequelizeLogging
wrapFetch(fetch, opts?)  // 'flare-redact/fetch'   → redact egress to named hosts
replayMaskFn(opts?)      // 'flare-redact/replay'  → rrweb maskTextFn/maskInputFn, Sentry maskFn
rrwebMasking(opts?)      // 'flare-redact/replay'  → options for rrweb record() or PostHog session_recording
createRedactionMiddleware(opts?) // 'flare-redact/middleware' → any function/handler
createAudit(opts?)       // 'flare-redact/audit'   → shadow mode: count findings, optional OpenTelemetry meter
shadowConsole(audit, console?, { enforce? }) // 'flare-redact/audit' → count console output

// from 'flare-redact/ml'
secretProbability(value, context?): number      // learned secret-vs-look-alike score, 0..1
extractFeatures(value, context?): number[]      // the raw feature vector

// from 'flare-redact/llm'
wrapOpenAI(client, opts?)                       // scrub prompts, restore replies (+streaming); chat + responses
wrapAnthropic(client, opts?)                    // same for messages.create + system + metadata
redactPrompt(text, opts?): { text, vault }

// from 'flare-redact/ai-sdk'
flareRedactMiddleware(opts?)                    // Vercel AI SDK: wrapLanguageModel({ model, middleware })
                                                // opts.session keeps one vault across calls

// from 'flare-redact/langchain'
flareRedactMiddleware(opts?)                    // LangChain: createAgent({ model, tools, middleware: [...] })

// from 'flare-redact/tool'
createScopedToolBoundary(opts?)                // scope-safe model ↔ tool/MCP boundary
createToolBoundary(opts?)                      // legacy single-trust-domain boundary
redactToolCall / redactToolResult / redactMcpMessage

// from 'flare-redact/agent'
createAgentFlow({ policy?, sinks, limits? })    // provenance + path + budget enforcement
flow.protectForModel(source, value)
flow.inspectForSink(sink, call)                 // no restoration or budget consumption
flow.authorizeForSink(sink, call)               // atomic restore or AgentFlowBlockedError
flow.restoreForApp(value) / revokeSource(source) / snapshot() / reset()

// from 'flare-redact/stream'
redactStream(opts?): Transform                  // chunk-safe + bounded multiline PEM redaction

// opts
// {
//   only?, enable?, disable?, custom?,   // which detectors run
//   detectors?: Detector[],              // replace the built-in set (e.g. a loaded pack)
//   mode?: 'mask' | 'label' | 'hash' | 'pseudonym' | 'surrogate',
//   transformSecret?, mask?, minConfidence?, refineConfidence?, semanticProvider?, limits?,
//   includeValues?: boolean,                // scan only; unsafe raw values
//   redactKeys?: boolean | RegExp | string[],
//   paths?: string[], remove?: boolean,       // JavaScript only: mask or delete by path
//   allow?: RegExp | string[],
//   terms?: string[] | { term: replacement }, termsCaseSensitive?,
// }

createSession(opts?)      // chat/AI apps: redact in, restore out, streaming, reset
```

## Why not a field allowlist?

Path-based redactors (like naming fields in a logger config) only hide the fields
you *remembered* to name. The leak is always the field you forgot: the free-text
message, the nested third-party payload, the string someone concatenated by hand.
flare-redact scans the actual values, so it doesn't depend on your memory.

Built-in patterns are reviewed for bounded structure, exercised by an
adversarial runtime suite, and protected by per-string input and finding limits.
JavaScript RegExp does not provide a formal linear-time guarantee, however, and
arbitrary custom detectors are trusted code. Run the included benchmarks on your
own runtime instead of treating a badge as a security proof:

```bash
npm run benchmark
npm run benchmark:adversarial
```

## Security boundaries

- Detection is best-effort; a clean scan is not proof that data contains no PII.
- `scan()` omits raw values by default. `includeValues` intentionally puts those
  secrets back into process memory and must stay out of external reports.
- `pseudonym` is keyed, deterministic pseudonymization, not NIST FF1 encryption.
- A vault map is sensitive; persist only the authenticated encrypted envelope.
- Restoring a placeholder intentionally reveals its original locally. Do not
  forward restored model output to another untrusted sink automatically.
- A model-produced tool name is untrusted input. Resolve it to a runtime-owned
  tool/trust-domain scope before calling `restoreForTool()`.
- FlareFlow policy, source ids, and sink ids are runtime-owned. A model may carry
  a token but must never choose the identity or capability used to restore it.
- FlareFlow controls exact placeholder declassification. It is not a general
  prompt-injection defense and cannot protect data already shown to the model.
- The legacy `createToolBoundary()` restores every placeholder in its shared
  vault. Use `createScopedToolBoundary()` whenever more than one tool or trust
  domain can receive model-produced arguments.
- The 24-language badge describes secret-key vocabulary and the cue words of the
  `entities` recogniser. That recogniser uses rules and name lists, not a trained
  model: a name with no cue and no list match is missed. Use a local
  `semanticProvider` when you need model-level recall.

Encrypted vaults do not protect a compromised host or secrets already resident
in process memory. Deterministic transforms reveal when two inputs are equal.
