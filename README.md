<p align="center">
  <img src="https://raw.githubusercontent.com/flare-collection/flare-redact/main/assets/flare-redact.svg" alt="flare-redact" width="160">
</p>

<h1 align="center">flare-redact</h1>

<p align="center">
  <b>Keep secrets and personal data out of your logs, Sentry, LLM prompts and commits.</b><br>
  It checks the values, not only the field names, and it runs in your own process.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/flare-redact"><img src="https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="JavaScript"></a>
  <a href="https://www.npmjs.com/package/flare-redact"><img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/python/README.md"><img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/go/README.md"><img src="https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/rust/README.md"><img src="https://img.shields.io/badge/Rust-333333?style=for-the-badge&logo=rust&logoColor=white" alt="Rust"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/java/README.md"><img src="https://img.shields.io/badge/Java-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" alt="Java"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/dotnet/README.md"><img src="https://img.shields.io/badge/C%23-512BD4?style=for-the-badge&logo=dotnet&logoColor=white" alt="C# and .NET"></a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/flare-redact"><img src="https://img.shields.io/npm/v/flare-redact?label=npm&logo=npm" alt="npm version"></a>
  <a href="https://pypi.org/project/flare-redact/"><img src="https://img.shields.io/pypi/v/flare-redact?label=PyPI&logo=pypi&logoColor=white" alt="PyPI version"></a>
  <a href="https://crates.io/crates/flare-redact"><img src="https://img.shields.io/crates/v/flare-redact?label=crates.io&logo=rust" alt="crates.io version"></a>
  <a href="https://github.com/flare-collection/flare-redact/actions/workflows/ci.yml"><img src="https://github.com/flare-collection/flare-redact/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#what-it-catches"><img src="https://img.shields.io/badge/detectors-157-4f46e5" alt="157 detectors"></a>
  <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#multilingual-secret-vocabulary-and-ids"><img src="https://img.shields.io/badge/human%20languages-24-4f46e5" alt="24 human languages"></a>
</p>

<p align="center">
  <a href="https://flare-collection.github.io/flare-redact/">Playground</a>
  · <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md">Guide</a>
  · <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#api">API</a>
  · <a href="https://flare-collection.github.io/flare-redact/guides/">Recipes</a>
  · <a href="https://flare-collection.github.io/flare-redact/llms-full.txt">Docs for AI assistants</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/flare-collection/flare-redact/main/assets/demo.svg" alt="Before and after: secrets and PII masked in a log line, across languages" width="820">
</p>

Someone logs an object, a session token was inside it, and now that token sits
in your log aggregator, your error tracker and an LLM provider's servers.
Redaction by field name only hides the fields you remembered to list.
**flare-redact** also looks at the values, so the AWS key pasted into a `note`
field and the card number inside a stack trace are masked too.

```js
import { redact } from 'flare-redact';

redact('User alice@corp.com paid with 4242 4242 4242 4242, token ghp_' + 'a'.repeat(36));
// → 'User a***@*** paid with **** **** **** 4242, token ghp_***'

redact({ user: 'bob@corp.com', password: 'hunter2', note: 'my key is AKIAIOSFODNN7EXAMPLE' });
// → { user: 'b***@***', password: '***', note: 'my key is AKIA***' }
```

Datadog's [`pup`](https://github.com/DataDog/pup) CLI uses the Rust crate for
its opt-in `--enable-pii-redaction`.

## Install

| Language | Install | Runs on | Plugs into |
|---|---|---|---|
| <a href="https://www.npmjs.com/package/flare-redact"><img src="https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black" alt="JavaScript"></a> <a href="https://www.npmjs.com/package/flare-redact"><img src="https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white" alt="TypeScript"></a> | `npm install flare-redact` | Node 20+, Bun, Deno, browsers, edge | everything [below](#works-with) |
| <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/python/README.md"><img src="https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white" alt="Python"></a> | `pip install flare-redact` | 3.9+ | `logging`, OpenAI, Anthropic, LangChain, pandas, Polars, DuckDB |
| <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/go/README.md"><img src="https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white" alt="Go"></a> | `go get github.com/flare-collection/flare-redact/sdk/go` | 1.21+ | `log/slog`, `net/http` |
| <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/rust/README.md"><img src="https://img.shields.io/badge/Rust-333333?logo=rust&logoColor=white" alt="Rust"></a> | `cargo add flare-redact` | 1.70+ | `serde_json` values |
| <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/java/README.md"><img src="https://img.shields.io/badge/Java-ED8B00?logo=openjdk&logoColor=white" alt="Java"></a> | [from source](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#python-go-rust-java-and-net) | 11+ | Logback, Log4j 2 |
| <a href="https://github.com/flare-collection/flare-redact/blob/main/sdk/dotnet/README.md"><img src="https://img.shields.io/badge/C%23-512BD4?logo=dotnet&logoColor=white" alt="C# and .NET"></a> | [from source](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#python-go-rust-java-and-net) | .NET 8, .NET Standard 2.0 | `Microsoft.Extensions.Logging`, Serilog |

All six engines run the same [detector spec](https://github.com/flare-collection/flare-redact/blob/main/spec/SPEC.md) and pass the same
[conformance suite](https://github.com/flare-collection/flare-redact/tree/main/spec/conformance),
so a Python service and a Go service mask the same text the same way. The cores
have no dependencies, except Rust: `regex`, `serde`, `serde_json`, `getrandom`.

## What you get

- **157 detectors** for API keys, tokens, JWTs, private keys, cards, IBANs,
  emails and national IDs, with a checksum test wherever one exists. 103 are on
  by default. The other five engines have 148: finding names and addresses from
  context (`entities`) and wallet seed phrases is JavaScript only.
- **A key rule that knows look-alikes.** `password`, `x-api-key` and `DD_APP_KEY`
  are masked; `max_tokens`, `nextPageToken` and `primary_key` stay readable.
- **Placeholders you can undo.** The model or the vendor sees `[FR_EMAIL_7f2a…]`,
  your app gets the real value back, streaming included.
- **Your path rules still work.** The `paths` syntax of fast-redact and pino
  (`items[*].card`, `headers["x-api-key"]`, plus `**.email`) and `remove`, with
  value detection on top ([switching guide](https://flare-collection.github.io/flare-redact/guides/migrate-to-flare-redact/)).
- **No model, no service, no network call.** `import` or `require`, and a 44 KB
  gzipped `flare-redact/lite` for the browser.
- **International by default: 24 languages** of secret vocabulary and national
  ID formats.

<p align="center">
  🇬🇧 🇨🇳 🇮🇳 🇪🇸 🇸🇦 🇫🇷 🇵🇹 🇷🇺 🇯🇵 🇩🇪 🇰🇷 🇹🇷 🇮🇹 🇮🇷 🇵🇱 🇺🇦 🇳🇱 🇻🇳 🇮🇩 🇹🇭 🇬🇷 🇮🇱 🇦🇿 🇷🇴
</p>

## Quick start

After `npm install flare-redact`, pick the way that suits you:

```bash
# No code change: everything console prints is redacted
node --import flare-redact/register app.js

# Let it read your package.json and print the lines to paste
npx flare-redact init
npx flare-redact init --hook   # also stop any commit that adds a secret
npx flare-redact init --ci     # also scan every pull request
```

<p align="center">
  <img src="https://raw.githubusercontent.com/flare-collection/flare-redact/main/assets/demo.gif" alt="node app.js prints an email, a password, a GitHub token, a database password and a card number; the same app started with --import flare-redact/register prints them masked" width="760">
</p>

Want more than the defaults? Choose a goal instead of a detector list:
`{ preset: 'logs' }`, `'llm'`, `'gdpr'` or `'strict'` ([what each adds](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#presets)).

In Python:

```python
from flare_redact import create_session

session = create_session(enable=["pii"])
safe = session.redact("Email the invoice to ada@example.com")
# Email the invoice to [FR_EMAIL_…]
session.restore(safe)
# Email the invoice to ada@example.com
```

## Works with

Each one links to its setup. Anything else takes one
[middleware](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#integrate-any-sdk-or-framework).

| Where | Library or tool |
|---|---|
| **Logs** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere"><img src="https://img.shields.io/badge/pino-687634?logo=pino&logoColor=white" alt="pino"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere"><img src="https://img.shields.io/badge/winston-333333?" alt="winston"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#no-code-change-at-all"><img src="https://img.shields.io/badge/console-333333?" alt="console"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere"><img src="https://img.shields.io/badge/Express-333333?logo=express&logoColor=white" alt="Express"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#database-query-logs"><img src="https://img.shields.io/badge/Prisma-2D3748?logo=prisma&logoColor=white" alt="Prisma"></a> |
| **LLM calls** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#redact-prompts-before-they-reach-an-llm"><img src="https://img.shields.io/badge/OpenAI-333333?" alt="OpenAI"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#redact-prompts-before-they-reach-an-llm"><img src="https://img.shields.io/badge/Anthropic-333333?logo=anthropic&logoColor=white" alt="Anthropic"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#every-provider-through-the-vercel-ai-sdk"><img src="https://img.shields.io/badge/Vercel_AI_SDK-333333?logo=vercel&logoColor=white" alt="Vercel AI SDK"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#langchain-agents"><img src="https://img.shields.io/badge/LangChain-1C3C3C?logo=langchain&logoColor=white" alt="LangChain"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#protect-tool-calls-and-mcp-loops"><img src="https://img.shields.io/badge/MCP-333333?logo=modelcontextprotocol&logoColor=white" alt="MCP"></a> |
| **Coding agents** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#the-sidecar-gateway"><img src="https://img.shields.io/badge/Claude_Code-D97757?logo=claude&logoColor=white" alt="Claude Code"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#the-sidecar-gateway"><img src="https://img.shields.io/badge/Codex-333333?" alt="Codex"></a> |
| **Errors and traces** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere"><img src="https://img.shields.io/badge/Sentry-362D59?logo=sentry&logoColor=white" alt="Sentry"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere"><img src="https://img.shields.io/badge/OpenTelemetry-425CC7?logo=opentelemetry&logoColor=white" alt="OpenTelemetry"></a> |
| **Commits and CI** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fail-a-build-when-a-secret-sneaks-in"><img src="https://img.shields.io/badge/GitHub_Actions-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fail-a-build-when-a-secret-sneaks-in"><img src="https://img.shields.io/badge/pre--commit-FAB040?logo=precommit&logoColor=black" alt="pre-commit"></a> |
| **Data** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-data-frames-and-sql-tables"><img src="https://img.shields.io/badge/pandas-150458?logo=pandas&logoColor=white" alt="pandas"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-data-frames-and-sql-tables"><img src="https://img.shields.io/badge/Polars-0075FF?logo=polars&logoColor=white" alt="Polars"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-data-frames-and-sql-tables"><img src="https://img.shields.io/badge/DuckDB-FFF000?logo=duckdb&logoColor=black" alt="DuckDB"></a> |
| **Test recordings** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-test-recordings-and-snapshots"><img src="https://img.shields.io/badge/Vitest-6E9F18?logo=vitest&logoColor=white" alt="Vitest"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-test-recordings-and-snapshots"><img src="https://img.shields.io/badge/Polly.js-333333?" alt="Polly.js"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-test-recordings-and-snapshots"><img src="https://img.shields.io/badge/vcrpy-333333?" alt="vcrpy"></a> |
| **Without code changes** | <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fluent-bit"><img src="https://img.shields.io/badge/Fluent_Bit-49BDA5?logo=fluentbit&logoColor=white" alt="Fluent Bit"></a> <a href="https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#the-sidecar-gateway"><img src="https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white" alt="Docker"></a> |

### Logs

```js
import pino from 'pino';
import { pinoRedact } from 'flare-redact/pino';

const log = pino(pinoRedact());
log.info({ user: 'bob@corp.com', token: 'ghp_…' }, 'login');
// {"user":"b***@***","token":"***","msg":"login", …}
```

winston: `format: winston.format.combine(winstonFormat(winston), winston.format.json())`
with `winstonFormat` from `flare-redact/winston`. Plain `console` has
`wrapConsole()` or the `--import` flag above.

ORM query logs too: Prisma, Drizzle, TypeORM, Knex and Sequelize hooks from
`flare-redact/db` mask bound parameters by the column they go into, so the
password in `["ada@example.com", "hunter2"]` is caught ([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#database-query-logs)).

Not sure what turning it on would hide? Run in shadow mode first:
`FLARE_REDACT_MODE=shadow` leaves the output as it is and prints what would have
been redacted, by detector and field, when the process exits ([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#measure-before-you-enforce)).

### LLM prompts

```js
import OpenAI from 'openai';
import { wrapOpenAI } from 'flare-redact/llm';

const openai = wrapOpenAI(new OpenAI());
```

```
your app sends  →  Email the invoice to alice@corp.com, card 4242 4242 4242 4242
the model sees  →  Email the invoice to [FR_EMAIL_7f2a…], card [FR_CREDIT_CARD_19be…]
your app gets   →  Sent to alice@corp.com. Card 4242 4242 4242 4242 wasn't stored.
```

It covers `chat.completions.create` and the Responses API (`responses.create`),
streaming included, along with the `user` and `metadata` fields.
`wrapAnthropic` does the same for Claude. On the Vercel AI SDK, one middleware
covers every provider: `wrapLanguageModel({ model, middleware: flareRedactMiddleware() })`
from `flare-redact/ai-sdk` ([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#every-provider-through-the-vercel-ai-sdk)).

LangChain agents take a middleware, in Python and in JavaScript. Tools run with
the real values, and the message stream shows them
([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#langchain-agents)):

```python
from langchain.agents import create_agent
from flare_redact.langchain import FlareRedactMiddleware  # pip install "flare-redact[langchain]"

agent = create_agent(
    "openai:gpt-5",
    tools=[send_email],
    middleware=[FlareRedactMiddleware(enable=["pii"])],
)
```

Tool calls, MCP messages and agent tool boundaries are covered too: see
[the guide](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#redact-prompts-before-they-reach-an-llm).

### Coding agents (Claude Code, Codex)

Run the gateway and point the agent at it. Secrets and PII in your files, tool
output and the agent's own context leave as placeholders and come back as real
values in its answers and edits:

```bash
npx flare-redact gateway --upstream https://api.anthropic.com
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
```

For Codex or any OpenAI-compatible agent, use `--upstream https://api.openai.com`
and `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`. A value keeps the same
placeholder on every turn, so the provider's prompt cache keeps working: a
three-turn Claude Code task cost $0.21 without the gateway and $0.19 through it,
one run each
([details](https://github.com/flare-collection/flare-redact/blob/main/docker/README.md#stable-placeholders-for-agents)).

### Sentry

```js
import * as Sentry from '@sentry/node';
import { sentryRedact } from 'flare-redact/sentry';

Sentry.init({ dsn: process.env.SENTRY_DSN, ...sentryRedact({ preset: 'gdpr' }) });
// Sentry 11 streams spans: sentryRedact({ preset: 'gdpr' }, { traceLifecycle: 'stream' })
```

Events, spans, logs and breadcrumbs are redacted in your process, before they
leave it. Sentry's own ids, release and stack frames stay intact, so grouping
and source maps keep working. [Details and limits](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#one-policy-everywhere).

For Session Replay, `Sentry.replayIntegration({ maskFn: replayMaskFn() })` from
`flare-redact/replay` masks only what is sensitive and keeps the rest of the
replay readable. rrweb and PostHog work the same way ([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#mask-session-replays)).

### Commits and CI

On GitHub, `uses: flare-collection/flare-redact@v1` annotates each finding on the pull request ([inputs](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fail-a-build-when-a-secret-sneaks-in)).

```bash
npx flare-redact init --hook         # pre-commit: scans only the lines being added
npx flare-redact --scan . --sarif    # CI: exits 1 on a finding, never prints the secret
```

Using [pre-commit](https://pre-commit.com)? In `.pre-commit-config.yaml` ([setup](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fail-a-build-when-a-secret-sneaks-in)):

```yaml
repos:
  - repo: https://github.com/flare-collection/flare-redact
    rev: v1.18.1
    hooks:
      - id: flare-redact
```

### Test recordings and snapshots

Cassettes, HAR files and snapshots are committed with the code. Clean them
before they are written, without breaking replay ([details](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#clean-test-recordings-and-snapshots)):

```python
import pytest
from flare_redact.recording import vcr_config as flare_vcr_config

@pytest.fixture(scope="module")
def vcr_config():
    return flare_vcr_config()   # vcrpy and pytest-recording
```

```js
export default { test: { snapshotSerializers: ['flare-redact/snapshot'] } };  // Vitest
polly.server.any().on('beforePersist', pollyBeforePersist());                  // Polly.js, from 'flare-redact/recording'
```

```bash
npx flare-redact --har < session.har > session.safe.har                        # any HAR file
```

### No code change in the service

Fluent Bit collects your logs? The [WASM filter](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#fluent-bit) redacts every
record on the node. Services that call OpenAI or Anthropic can point at the
[sidecar gateway](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#the-sidecar-gateway), which redacts request bodies on the
way out, whatever language they are written in.

## How it compares

| Tool | What it does well | What flare-redact adds |
|---|---|---|
| Logger path redaction (pino `redact`, fast-redact) | Fast masking of the fields you list | The same `paths` syntax, plus secrets in fields you never listed and inside free text |
| Key-name redactors (redact-secrets, deep-redact) | Mask values under sensitive-looking keys | A key rule that keeps `max_tokens` and `nextPageToken` readable, plus value detection |
| Sentry server-side scrubbing | Scrubs sensitive-looking fields once events reach Sentry | Redacts in your process, before the event leaves it |
| gitleaks, TruffleHog | Find secrets in git history and files | Masks secrets at runtime in logs, errors and prompts. Use both |
| Microsoft Presidio | Model-based PII detection in prose, as a Python service | Runs in-process with no model and no dependencies; plug a model in with `semanticProvider` when you need that recall |

On one log record with nine planted secrets, fast-redact with five listed paths
takes 1.6 µs and catches 5; flare-redact with its defaults takes 18 µs and
catches all 9, including the key and email in the message, the token in a URL
and the password in an error string. If the paths are all you need, fast-redact
is faster. Run [`bench/object-redactors.mjs`](https://github.com/flare-collection/flare-redact/blob/main/bench/object-redactors.mjs) on your
own records; the [comparison of nine Node.js redaction libraries](https://flare-collection.github.io/flare-redact/guides/best-nodejs-redaction-libraries/)
has the full table, and the [switching guide](https://flare-collection.github.io/flare-redact/guides/migrate-to-flare-redact/)
maps every option.

## FAQ

**How do I hide API keys and passwords in Node.js logs?**
Start the app with `node --import flare-redact/register app.js`, or add
`pinoRedact()` or `winstonRedact()` to your logger. Nothing else to configure.

**How do I keep customer data out of OpenAI or Claude API calls?**
Wrap the client with `wrapOpenAI` or `wrapAnthropic`, or on the Vercel AI SDK
add `flareRedactMiddleware()` to the model. Sensitive values become
placeholders before the request is sent and are restored in the reply.

**What is the best redaction library for Node.js?**
It depends on where your secrets are. For fields you can list, fast-redact or
pino's `redact` is fastest. For secrets inside strings (error messages, URLs,
prompts) you need one that reads values. The
[comparison](https://flare-collection.github.io/flare-redact/guides/best-nodejs-redaction-libraries/)
runs nine libraries on the same record.

**I already use pino's `redact` or fast-redact. Do I have to drop it?**
No. Spread `pinoRedact()` next to your `redact` list, or move the list into
`redact(obj, { paths })`: the syntax is the same, and `remove: true` works too.

**Will it slow my app down?**
It runs in your process with no model and no network call, and its patterns are
bounded and tested against hostile input. `npm run benchmark` measures it on
your own runtime.

**How do I redact PII in Python before calling OpenAI?**
`pip install flare-redact`, then `create_session(enable=["pii"]).redact(prompt)`
before the call and `session.restore(reply)` after it. The Python package has no
dependencies and gives the same output as the JavaScript one.

**Is there a JavaScript alternative to Microsoft Presidio?**
Yes. flare-redact finds secrets, card numbers, IBANs, national IDs and, with
`enable: ['entities']`, names and addresses in prose from cues in 24 languages,
all in process. Presidio's trained model finds more names with no cue; plug a
model in with `semanticProvider` if you need that.

**How do I keep secrets out of what Claude Code or Codex sends to the model?**
Run the agent through the [sidecar gateway](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#the-sidecar-gateway)
(`ANTHROPIC_BASE_URL` pointed at it). Keys in files the agent reads are
replaced before the request leaves your machine. See
[Coding agents](#coding-agents-claude-code-codex).

**How do I redact OpenTelemetry spans and logs?**
Wrap your exporter's processor in `RedactingSpanProcessor` or
`RedactingLogRecordProcessor` from `flare-redact/otel`. Attributes, events,
status messages and log bodies are redacted; ids, times and token counts stay.

**Does it catch everything?**
No tool does. Detection is best-effort, and names in prose are found by rules,
not a trained model. Read the [security boundaries](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#security-boundaries)
before relying on it for compliance.

## For AI coding assistants

The docs site serves [`llms.txt`](https://flare-collection.github.io/flare-redact/llms.txt)
and [`llms-full.txt`](https://flare-collection.github.io/flare-redact/llms-full.txt).
Add one line to your `AGENTS.md`, `CLAUDE.md` or `.cursor/rules` so generated
code uses the library instead of ad-hoc regexes:

```
For masking secrets or PII in logs, prompts or datasets, use the flare-redact
package (API: https://flare-collection.github.io/flare-redact/llms-full.txt).
```

## Documentation

- [Guide](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md): every feature, option and integration, with examples
- [What it catches](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#what-it-catches): the full detector list
- [API reference](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#api) and [CLI](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#cli)
- [Recipes](https://flare-collection.github.io/flare-redact/guides/) and [runnable examples](https://github.com/flare-collection/flare-redact/blob/main/docs/guide.md#runnable-examples)
- [Changelog](https://github.com/flare-collection/flare-redact/blob/main/CHANGELOG.md), [migrating from 0.9](https://github.com/flare-collection/flare-redact/blob/main/MIGRATION.md), [security policy](https://github.com/flare-collection/flare-redact/blob/main/SECURITY.md)

## Contributing

Bug reports, new detectors and fixes are welcome: see [CONTRIBUTING.md](https://github.com/flare-collection/flare-redact/blob/main/CONTRIBUTING.md).
Found a leak that flare-redact missed? Please report it privately through
[SECURITY.md](https://github.com/flare-collection/flare-redact/blob/main/SECURITY.md).

If flare-redact kept a secret out of your logs, a star helps other people find it.

## License

MIT © Umud Hasanli
