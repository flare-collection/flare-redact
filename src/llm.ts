import { createVault, buildStreamRestore, escapeEntriesForJson, hideKnown, perCallVaultOptions, requestsJsonOutput, type Vault, type VaultOptions } from './vault.js';

export type { Vault, VaultOptions } from './vault.js';
export { createVault } from './vault.js';

const WRAPPED = Symbol.for('flare-redact.wrapped');

/**
 * A streaming restorer. `json` is for text that is JSON (tool-call arguments,
 * partial JSON, JSON-mode output): the originals go in escaped, so the
 * assembled text stays valid JSON and a restored value cannot add or replace
 * fields in it.
 */
function makeStreamRestorer(vault: Vault, json = false) {
  return buildStreamRestore(json ? escapeEntriesForJson(vault.entries()) : vault.entries());
}

/** Redact a prompt and hand back the vault so you can restore the reply yourself. */
export function redactPrompt(text: string, opts: VaultOptions = {}): { text: string; vault: Vault } {
  const vault = createVault(opts);
  return { text: vault.redact(text), vault };
}

/**
 * The request fields, besides the prompt itself, that carry user data to the
 * provider: the end-user id (often an email) and free-form metadata.
 */
function redactFields<P extends Record<string, unknown>>(params: P, vault: Vault, fields: readonly string[]): P {
  const out: Record<string, unknown> = { ...params };
  for (const field of fields) {
    if (params[field] !== undefined && params[field] !== null) out[field] = vault.redact(params[field]);
  }
  // A value found in one field is hidden in the fields before it too.
  for (const field of fields) if (out[field] !== undefined) out[field] = hideKnown(vault, out[field]);
  return out as P;
}

/**
 * Wrap an OpenAI client so secrets and PII are stripped from every prompt
 * before it leaves your process, and restored in the reply. Both the Chat
 * Completions API (`chat.completions.create`: messages) and the Responses API
 * (`responses.create`: input, instructions) are covered, both with `user`,
 * `safety_identifier` and `metadata`. The model never sees the real values; your app still gets the
 * right answer. Streaming works, and wrapping the same client twice is a no-op.
 *
 * Mutates and returns the client.
 */
export function wrapOpenAI<T extends OpenAILike>(client: T, options: VaultOptions = {}): T {
  const opts = perCallVaultOptions(options);
  const completions = client?.chat?.completions as (OpenAICompletions & Marked) | undefined;
  const responses = client?.responses as (OpenAIResponses & Marked) | undefined;
  const hasCompletions = !!completions && typeof completions.create === 'function';
  const hasResponses = !!responses && typeof responses.create === 'function';
  if (!hasCompletions && !hasResponses) {
    throw new Error('wrapOpenAI: expected a client with chat.completions.create or responses.create');
  }

  if (hasCompletions && !completions[WRAPPED]) {
    const original = completions.create.bind(completions) as unknown as OpenAICreate;
    completions.create = (params: OpenAIParams, ...rest: unknown[]) => {
      const vault = createVault(opts);
      const redacted = redactFields(params ?? {}, vault, ['messages', 'user', 'safety_identifier', 'metadata']);
      const result = original(redacted, ...rest);
      if (params?.stream) return wrapOpenAIStream(result, vault, requestsJsonOutput(params));
      // vault.restore escapes originals inside strings that are JSON documents,
      // which covers tool_calls[].function.arguments and JSON-mode content.
      return Promise.resolve(result).then((res) => vault.restore(res));
    };
    completions[WRAPPED] = true;
  }

  if (hasResponses && !responses[WRAPPED]) {
    const original = responses.create.bind(responses) as unknown as OpenAICreate;
    responses.create = (params: OpenAIParams, ...rest: unknown[]) => {
      const vault = createVault(opts);
      const redacted = redactFields(params ?? {}, vault, ['input', 'instructions', 'user', 'safety_identifier', 'metadata']);
      const result = original(redacted, ...rest);
      if (params?.stream) return wrapResponsesStream(result, vault, requestsJsonOutput(params));
      return Promise.resolve(result).then((res) => vault.restore(res));
    };
    responses[WRAPPED] = true;
  }
  return client;
}

/**
 * The Responses API streams typed events. A `*.delta` event carries a piece of
 * text, restored across piece boundaries per output item and content part; the
 * matching `*.done` event first gets any text still held back, then is restored
 * whole, as is every other event (`response.completed` holds the full reply).
 */
async function* wrapResponsesStream(result: unknown, vault: Vault, jsonText: boolean): AsyncGenerator<unknown> {
  const stream = (await result) as AsyncIterable<ResponsesEvent>;
  const restorers = new Map<string, { restorer: ReturnType<typeof makeStreamRestorer>; event: ResponsesEvent }>();
  const keyOf = (family: string, event: ResponsesEvent) =>
    `${family}|${String(event.item_id ?? event.output_index ?? 0)}|${String(event.content_index ?? 0)}`;
  const tailEvent = (family: string, event: ResponsesEvent, delta: string) => {
    const out: ResponsesEvent = { type: `${family}.delta`, delta };
    for (const field of ['item_id', 'output_index', 'content_index', 'summary_index'] as const) {
      if (event[field] !== undefined) out[field] = event[field];
    }
    return out;
  };

  for await (const event of stream) {
    const type = typeof event?.type === 'string' ? event.type : '';
    if (type.endsWith('.delta') && typeof event.delta === 'string') {
      const family = type.slice(0, -'.delta'.length);
      const key = keyOf(family, event);
      let entry = restorers.get(key);
      if (!entry) {
        // Tool-call arguments are JSON text; output text is when the request asked for JSON.
        entry = { restorer: makeStreamRestorer(vault, jsonText || family.endsWith('arguments')), event };
        restorers.set(key, entry);
      }
      yield { ...event, delta: entry.restorer.push(event.delta) };
      continue;
    }
    if (type.endsWith('.done')) {
      const family = type.slice(0, -'.done'.length);
      const key = keyOf(family, event);
      const entry = restorers.get(key);
      if (entry) {
        restorers.delete(key);
        const tail = entry.restorer.flush();
        if (tail) yield tailEvent(family, entry.event, tail);
      }
    }
    yield vault.restore(event);
  }
  for (const [key, entry] of restorers) {
    const tail = entry.restorer.flush();
    if (tail) yield tailEvent(key.slice(0, key.indexOf('|')), entry.event, tail);
  }
}

async function* wrapOpenAIStream(result: unknown, vault: Vault, jsonContent: boolean): AsyncGenerator<unknown> {
  const stream = (await result) as AsyncIterable<OpenAIChunk>;
  const restorers = new Map<string, ReturnType<typeof makeStreamRestorer>>();
  // Tool arguments are always JSON; content is JSON when response_format asks for it.
  const getRestorer = (key: string) => {
    let restorer = restorers.get(key);
    if (!restorer) {
      restorer = makeStreamRestorer(vault, jsonContent || key.includes(':tool:'));
      restorers.set(key, restorer);
    }
    return restorer;
  };
  let last: OpenAIChunk | undefined;
  for await (const chunk of stream) {
    last = chunk;
    yield {
      ...chunk,
      choices: chunk.choices.map((choice, choicePosition) => {
        const choiceIndex = choice.index ?? choicePosition;
        const delta = choice.delta;
        if (!delta) return choice;
        let nextDelta = delta;
        if (typeof delta.content === 'string') {
          nextDelta = {
            ...nextDelta,
            content: getRestorer(`choice:${choiceIndex}:content`).push(delta.content),
          };
        }
        if (Array.isArray(delta.tool_calls)) {
          nextDelta = {
            ...nextDelta,
            tool_calls: delta.tool_calls.map((call, callPosition) => {
              const args = call.function?.arguments;
              if (typeof args !== 'string') return call;
              const callIndex = call.index ?? callPosition;
              return {
                ...call,
                function: {
                  ...call.function,
                  arguments: getRestorer(`choice:${choiceIndex}:tool:${callIndex}`).push(args),
                },
              };
            }),
          };
        }
        return { ...choice, delta: nextDelta };
      }),
    };
  }
  for (const [key, restorer] of restorers) {
    const tail = restorer.flush();
    if (!tail) continue;
    const base = last ? { id: last.id, object: last.object, model: last.model } : {};
    const tool = /^choice:(\d+):tool:(\d+)$/.exec(key);
    const content = /^choice:(\d+):content$/.exec(key);
    const choiceIndex = Number(tool?.[1] ?? content?.[1] ?? 0);
    const delta = tool
      ? { tool_calls: [{ index: Number(tool[2]), function: { arguments: tail } }] }
      : { content: tail };
    yield { ...base, choices: [{ index: choiceIndex, delta, finish_reason: null }] };
  }
}

/**
 * Wrap an Anthropic client so secrets and PII are stripped from every message,
 * the system prompt and the metadata (`metadata.user_id`) before it's sent,
 * and restored in the reply. Streaming works, and wrapping the same client
 * twice is a no-op.
 *
 * Mutates and returns the client.
 */
export function wrapAnthropic<T extends AnthropicLike>(client: T, options: VaultOptions = {}): T {
  const opts = perCallVaultOptions(options);
  const messages = client?.messages as (AnthropicMessages & Marked) | undefined;
  if (!messages || typeof messages.create !== 'function') {
    throw new Error('wrapAnthropic: expected a client with messages.create');
  }
  if (messages[WRAPPED]) return client;
  const original = messages.create.bind(messages) as unknown as AnthropicCreate;

  messages.create = (params: AnthropicParams, ...rest: unknown[]) => {
    const vault = createVault(opts);
    const redacted = redactFields(params ?? {}, vault, ['messages', 'system', 'metadata']);
    const result = original(redacted, ...rest);
    if (params?.stream) return wrapAnthropicStream(result, vault, requestsJsonOutput(params));
    return Promise.resolve(result).then((res) => vault.restore(res));
  };
  messages[WRAPPED] = true;
  return client;
}

async function* wrapAnthropicStream(result: unknown, vault: Vault, jsonText: boolean): AsyncGenerator<unknown> {
  const stream = (await result) as AsyncIterable<AnthropicEvent>;
  const restorers = new Map<string, ReturnType<typeof makeStreamRestorer>>();
  // partial_json is the tool input as JSON text; text deltas are prose unless
  // the request asked for structured output (output_config.format).
  const getRestorer = (key: string) => {
    let restorer = restorers.get(key);
    if (!restorer) {
      restorer = makeStreamRestorer(vault, jsonText || key.startsWith('json:'));
      restorers.set(key, restorer);
    }
    return restorer;
  };
  // What a block's restorers still hold goes out as that block's last delta,
  // before the event that ends the block: a client stops reading a block's
  // deltas at content_block_stop, and the whole message at message_stop.
  function* flushHeld(only?: number): Generator<unknown> {
    for (const [key, restorer] of [...restorers]) {
      const [kind, rawIndex] = key.split(':');
      const index = Number(rawIndex);
      if (only !== undefined && index !== only) continue;
      restorers.delete(key);
      const tail = restorer.flush();
      if (!tail) continue;
      const delta = kind === 'json'
        ? { type: 'input_json_delta', partial_json: tail }
        : { type: 'text_delta', text: tail };
      yield { type: 'content_block_delta', index, delta };
    }
  }
  for await (const event of stream) {
    const text = event?.delta?.text;
    const partialJson = event?.delta?.partial_json;
    const index = event?.index ?? 0;
    if (event?.type === 'content_block_stop') {
      yield* flushHeld(index);
      yield event;
    } else if (event?.type === 'message_delta' || event?.type === 'message_stop') {
      yield* flushHeld();
      yield event;
    } else if (event?.type === 'content_block_delta' && typeof text === 'string') {
      yield { ...event, delta: { ...event.delta, text: getRestorer(`text:${index}`).push(text) } };
    } else if (event?.type === 'content_block_delta' && typeof partialJson === 'string') {
      yield {
        ...event,
        delta: {
          ...event.delta,
          partial_json: getRestorer(`json:${index}`).push(partialJson),
        },
      };
    } else {
      yield event;
    }
  }
  // A stream cut short still hands back what was held.
  yield* flushHeld();
}

type Marked = { [WRAPPED]?: boolean };

interface OpenAIParams {
  messages?: Array<{ content: unknown; [k: string]: unknown }>;
  stream?: boolean;
  [k: string]: unknown;
}
interface OpenAIChunk {
  id?: unknown;
  object?: unknown;
  model?: unknown;
  choices: Array<{
    index?: number;
    delta?: {
      content?: unknown;
      tool_calls?: Array<{
        index?: number;
        function?: { arguments?: unknown; [k: string]: unknown };
        [k: string]: unknown;
      }>;
      [k: string]: unknown;
    };
    [k: string]: unknown;
  }>;
  [k: string]: unknown;
}
// `create` is typed loosely on purpose: the real SDKs overload it and require
// fields such as `model`, so a precise signature here would reject them under
// --strict. Inside, it is called as OpenAICreate.
type AnyCreate = (...args: never[]) => unknown;
type OpenAICreate = (params: OpenAIParams, ...rest: unknown[]) => unknown;
interface OpenAICompletions {
  create: AnyCreate;
}
interface OpenAIResponses {
  create: AnyCreate;
}
interface ResponsesEvent {
  type?: string;
  delta?: unknown;
  item_id?: unknown;
  output_index?: unknown;
  content_index?: unknown;
  summary_index?: unknown;
  [k: string]: unknown;
}
/** An OpenAI client: Chat Completions, the Responses API, or both. */
type OpenAILike =
  | { chat: { completions: OpenAICompletions }; responses?: OpenAIResponses }
  | { chat?: { completions?: OpenAICompletions }; responses: OpenAIResponses };

interface AnthropicParams {
  messages?: Array<{ content: unknown; [k: string]: unknown }>;
  system?: unknown;
  stream?: boolean;
  [k: string]: unknown;
}
interface AnthropicEvent {
  type?: string;
  index?: number;
  delta?: { text?: unknown; partial_json?: unknown; [k: string]: unknown };
  [k: string]: unknown;
}
type AnthropicCreate = (params: AnthropicParams, ...rest: unknown[]) => unknown;
interface AnthropicMessages {
  create: AnyCreate;
}
interface AnthropicLike {
  messages: AnthropicMessages;
}
