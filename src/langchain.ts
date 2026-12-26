/**
 * An agent middleware for LangChain JS v1. The model provider only ever sees
 * placeholders; the agent state, the tools and the caller keep the real values,
 * streamed or not.
 *
 *   import { createAgent } from 'langchain';
 *   import { flareRedactMiddleware } from 'flare-redact/langchain';
 *
 *   const agent = createAgent({ model, tools, middleware: [flareRedactMiddleware({ preset: 'llm' })] });
 *
 * Put it first in the list: the ones after it then work with placeholders too,
 * also when they ask a model of their own, and what they add to the prompt is
 * redacted at the model. Only a middleware that swaps the model, such as
 * `modelFallbackMiddleware`, goes before it. After it, the model it brings gets
 * the redacted prompt, but text added on the way is not looked at again, and
 * structured output is checked before it is restored.
 *
 * The types here are structural on purpose: the package does not depend on
 * `langchain`, and `createAgent` takes any object with these hooks.
 */

import { buildJsonAwareRestore, buildStreamRestore, createVault, escapeEntriesForJson, hideKnown, perCallVaultOptions, type IncrementalRestorer, type Vault, type VaultOptions } from './vault.js';

export type { VaultOptions } from './vault.js';

/** The middleware object. It satisfies `AgentMiddleware` from `langchain` without importing it. */
export interface FlareRedactAgentMiddleware {
  readonly name: 'flareRedactMiddleware';
  wrapModelCall<Request extends { messages: unknown[] }, Response>(
    request: Request,
    handler: (request: Request) => Response | PromiseLike<Response>,
  ): Promise<Response>;
}

type Obj = Record<string, unknown>;
type Method = (...args: unknown[]) => unknown;

const isObj = (value: unknown): value is Obj => typeof value === 'object' && value !== null && !Array.isArray(value);

/** A plain object, also one from another realm (a VM context, Jest). */
const isPlain = (value: unknown): value is Obj => {
  if (!isObj(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === null || Object.getPrototypeOf(proto) === null;
};

/** Keys that route a part or point at a file. Never rewritten. */
const STRUCTURAL = new Set([
  'type', 'role', 'tool_call_id', 'toolCallId', 'tool_use_id', 'call_id', 'item_id', 'container_id',
  'file_id', 'fileId', 'file_uri', 'fileUri', 'image_url', 'b64_json',
  'mime_type', 'mimeType', 'media_type', 'mediaType', 'source_type', 'cache_control',
]);
/** Keys that identify or sign what a model wrote. In a tool result or a user's message they are data. */
const FROM_MODEL = new Set([
  'id', 'index', 'status', 'format',
  'signature', 'signatures', 'thoughtSignature', 'thought_signature', 'encrypted_content', 'encrypted_index', 'encrypted_stdout',
]);

/**
 * Content block types whose fields are known. Anything else, such as an object
 * a tool returned with a `type` of its own, is redacted whole, names and ids
 * included.
 */
const KNOWN_BLOCK = /^(?:text|text-plain|text_delta|(?:input|output|summary|reasoning)_text|refusal|reasoning|reasoning_content|thinking|redacted_thinking|compaction|(?:input_)?(?:image|audio|file)|image_url|video|document|media|computer_screenshot|input_json_delta|non_standard|container_upload|functionCall|functionResponse|executableCode|codeExecutionResult)$|(?:tool_use|tool_result|(?:tool|function|mcp|computer|shell|interpreter|search|generation|patch)_call(?:_chunk|_output|_result)?|search_result|execution_result|execution_output|fetch_result)$/;
const MEDIA_BLOCK = /image|audio|video|file|document|media|^url$/;
const ENCODED_BLOCK = /image|audio|video|file|document|media|base64|redacted|encrypted/;
const TOOL_BLOCK = /tool|call|function/i;

/** Fields holding objects of a fixed shape, whether or not they carry a `type`. */
const FIXED_SHAPE = new Set([
  'source', 'function', 'file', 'input_audio', 'functionCall', 'executableCode', 'codeExecutionResult', 'citations', 'annotations',
  'tool_calls', 'function_call', 'audio', 'reasoning', 'reasoning_details', 'reasoningContent', 'reasoningText', 'extras',
]);
/** Fields holding content blocks again. */
const NESTED_BLOCKS = new Set(['content', 'summary', 'output', 'value', 'tool_outputs', 'originalTextContentBlock']);

/** Settings of a request that name the end user, often with an email address. */
const USER_SETTINGS = ['user', 'safety_identifier'] as const;

const BASE64_URI = /^data:[\w.+/;=-]{0,200};base64,/i;

/** Bytes, or text that is base64 from start to end. Prose has spaces, so it is not. */
const isEncoded = (value: unknown): boolean =>
  typeof value === 'string' ? !/[^A-Za-z0-9+/=_\r\n-]/.test(value.replace(BASE64_URI, '')) : !isPlain(value) && !Array.isArray(value);

const isStructural = (key: string, value: unknown, type: string, fromModel: boolean): boolean => {
  if (STRUCTURAL.has(key)) return true;
  if (fromModel && FROM_MODEL.has(key)) return true;
  switch (key) {
    // The tool a model calls. In what a tool returned, a name is data.
    case 'name':
      return fromModel && (!type || TOOL_BLOCK.test(type));
    case 'data':
      return (!type || ENCODED_BLOCK.test(type)) && isEncoded(value);
    case 'file_data':
      return isEncoded(value);
    case 'url':
    case 'detail':
      return MEDIA_BLOCK.test(type);
    case 'result':
      return type === 'image_generation_call';
    default:
      // LangChain's own maps of ids and signatures, such as __openai_function_call_ids__.
      return fromModel && key.startsWith('__');
  }
};

/** What a model thought before it answered, or its own summary of the conversation. */
const REASONING_BLOCK = /^(?:thinking|redacted_thinking|compaction|reasoning(?:_content|\.\w+)?)$/;
/** The same outside the content blocks, where a provider package keeps it beside the answer. */
const REASONING_FIELDS = new Set(['reasoning', 'reasoning_content', 'reasoning_details']);

/** Whether a provider signed or encrypted a part. Bedrock nests the signature one or two levels down. */
const isSigned = (part: unknown): boolean =>
  isPlain(part) && (part.type === 'redacted_thinking'
    || ['signature', 'thoughtSignature', 'thought_signature', 'encrypted_content'].some((key) => typeof part[key] === 'string' && part[key] !== '')
    || ['extras', 'reasoningText', 'reasoningContent'].some((key) => isSigned(part[key])));

/**
 * How a value was reached: field names, and for a list item the item itself,
 * whose `index`, `id` and `type` say which streamed block it belongs to.
 */
type Path = ReadonlyArray<string | Obj>;

const fieldOf = (path: Path): string => {
  for (let i = path.length - 1; i >= 0; i--) {
    const step = path[i];
    if (typeof step === 'string') return step;
  }
  return '';
};

interface Visitor {
  /** A string, or a value to take whole: tool arguments, a block of unknown type. */
  leaf(value: unknown, path: Path): unknown;
  /** Whether a reasoning part of a model's message stays as it is. */
  keeps(part: unknown): boolean;
}

/**
 * Reasoning is never restored, so the state keeps the placeholders the model
 * wrote. A provider rejects signed reasoning that comes back changed; other
 * reasoning is redacted like any text when it is sent again.
 */
const incoming = (leaf: Visitor['leaf']): Visitor => ({ leaf, keeps: () => true });

// The walks below return the same object when nothing in it changed, so an
// untouched message is passed on as it is and never copied.

function mapObject(obj: Obj, fn: (value: unknown, key: string) => unknown): Obj {
  let changed = false;
  const entries = Object.entries(obj).map(([key, value]): [string, unknown] => {
    const next = fn(value, key);
    if (next !== value) changed = true;
    return [key, next];
  });
  return changed ? Object.fromEntries(entries) : obj;
}

function mapList(list: unknown[], fn: (value: unknown) => unknown): unknown[] {
  const out = list.map(fn);
  return out.some((value, i) => value !== list[i]) ? out : list;
}

/** Every member name in plain data. A model fills them in and a provider gets them as text, like the values. */
function mapNames(value: unknown, fn: (name: string) => string): unknown {
  if (Array.isArray(value)) return mapList(value, (item) => mapNames(item, fn));
  if (!isPlain(value)) return value;
  let changed = false;
  const entries = Object.entries(value).map(([name, item]): [string, unknown] => {
    const entry: [string, unknown] = [fn(name), mapNames(item, fn)];
    if (entry[0] !== name || entry[1] !== item) changed = true;
    return entry;
  });
  return changed ? Object.fromEntries(entries) : value;
}

/** Every string of plain data, also inside nested objects and arrays, and the member names. */
function mapStrings(value: unknown, fn: (text: string) => string): unknown {
  const walk = (item: unknown): unknown => {
    if (typeof item === 'string') return fn(item);
    if (Array.isArray(item)) return mapList(item, walk);
    return isPlain(item) ? mapObject(item, walk) : item;
  };
  return mapNames(walk(value), fn);
}

/** A copy of the lists and plain objects in a value, to see later whether one was edited in place. */
function snapshot(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(snapshot);
  return isPlain(value) ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, snapshot(item)])) : value;
}

function isSame(a: unknown, b: unknown): boolean {
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((item, i) => isSame(item, b[i]));
  if (!isPlain(a)) return Object.is(a, b);
  if (!isPlain(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.prototype.hasOwnProperty.call(b, key) && isSame(a[key], b[key]));
}

/** What a message holds that `mapMessage` reads. */
const contents = (message: Obj): unknown[] => [
  message.content, message.name, message.tool_calls, message.invalid_tool_calls, message.tool_call_chunks, message.additional_kwargs,
  isPlain(message.response_metadata) ? message.response_metadata.output : undefined,
];

function mapPart(value: unknown, path: Path, visit: Visitor, fromModel: boolean, fixedShape: boolean): unknown {
  if (Array.isArray(value)) {
    return mapList(value, (item) => mapPart(item, [...path, isPlain(item) ? item : {}], visit, fromModel, fixedShape));
  }
  if (isPlain(value) && (fixedShape || (typeof value.type === 'string' && KNOWN_BLOCK.test(value.type)))) {
    return mapFields(value, path, visit, fromModel);
  }
  return visit.leaf(value, path);
}

function mapFields(block: Obj, path: Path, visit: Visitor, fromModel: boolean): Obj {
  const type = typeof block.type === 'string' ? block.type : '';
  if (fromModel && REASONING_BLOCK.test(type) && visit.keeps(block)) return block;
  return mapObject(block, (value, key) => {
    if (isStructural(key, value, type, fromModel)) return value;
    if (fromModel && REASONING_FIELDS.has(key) && visit.keeps(value)) return value;
    const at = [...path, key];
    return FIXED_SHAPE.has(key) || NESTED_BLOCKS.has(key) ? mapPart(value, at, visit, fromModel, FIXED_SHAPE.has(key)) : visit.leaf(value, at);
  });
}

/** The same message with some fields replaced: class, id and metadata stay. */
function copyMessage(message: Obj, changes: Obj): Obj {
  const out = Object.assign(Object.create(Object.getPrototypeOf(message) as object | null) as Obj, message, changes);
  // LangChain serializes a message from its constructor arguments, which hold
  // those of the message it was copied from when it was made by spreading one.
  if (isObj(message.lc_kwargs)) {
    const { lc_kwargs: _copiedFrom, ...kwargs } = message.lc_kwargs;
    out.lc_kwargs = { ...kwargs, ...changes };
  }
  return out;
}

/** The parts of a message that carry text: everything a provider package sends, or reads back. */
function mapMessage(message: unknown, visit: Visitor): unknown {
  if (!isObj(message)) return mapPart(message, ['content'], visit, false, false);
  // Only a model signs its reasoning; the same fields in a tool result are just data.
  const fromModel = message.type === 'ai' || message.role === 'assistant';
  const changes: Obj = {};
  const put = (key: string, next: unknown): void => {
    if (next !== message[key]) changes[key] = next;
  };
  put('content', mapPart(message.content, ['content'], visit, fromModel, false));
  // Who wrote it, often an email. The name of a tool or an agent is not data.
  if ((message.type === 'human' || message.role === 'user') && typeof message.name === 'string') put('name', visit.leaf(message.name, ['name']));
  for (const key of ['tool_calls', 'invalid_tool_calls', 'tool_call_chunks']) {
    if (Array.isArray(message[key])) put(key, mapPart(message[key], [key], visit, fromModel, true));
  }
  if (isPlain(message.additional_kwargs)) put('additional_kwargs', mapFields(message.additional_kwargs, ['additional_kwargs'], visit, fromModel));
  // ChatOpenAI sends the output items of an earlier Responses API reply back as they are here.
  if (isPlain(message.response_metadata) && Array.isArray(message.response_metadata.output)) {
    const output = mapPart(message.response_metadata.output, ['response_metadata', 'output'], visit, fromModel, true);
    if (output !== message.response_metadata.output) put('response_metadata', { ...message.response_metadata, output });
  }
  return Object.keys(changes).length ? copyMessage(message, changes) : message;
}

/** Visits what can hold text and hands each value to `next`, with the field name it had. */
const outgoing = (next: (value: unknown, field: string) => unknown): Visitor => ({
  leaf: (value, path) =>
    value === null || value === undefined || typeof value === 'boolean' || (typeof value === 'string' && BASE64_URI.test(value) && isEncoded(value))
      ? value
      : next(value, fieldOf(path)),
  keeps: isSigned,
});

/** Fields a provider streams in pieces, to be joined by appending. */
const STREAMED = new Set([
  'content', 'text', 'refusal', 'transcript', 'input', 'args', 'arguments', 'partial_json',
]);
/** The ones among them that hold JSON text. */
const STREAMED_JSON = new Set(['input', 'args', 'arguments', 'partial_json']);

/** Restores the chunks of one streamed reply, also when a placeholder is split over chunks. */
class ReplyStream {
  readonly #entries: Array<[string, string]>;
  readonly #whole: (text: string) => string;
  readonly #open = new Map<string, { path: Path; restorer: IncrementalRestorer }>();
  /** The last chunk passed on, to build the closing ones like it. */
  last: Obj | undefined;

  constructor(entries: Array<[string, string]>, whole: (text: string) => string) {
    this.#entries = entries;
    this.#whole = whole;
  }

  static #key(path: Path): string {
    return path.map((step) => (typeof step === 'string' ? step : String(step.index ?? `${String(step.type)}:${String(step.id)}`))).join('\u0000');
  }

  text(piece: string, path: Path): string {
    const key = ReplyStream.#key(path);
    let open = this.#open.get(key);
    if (!open) {
      if (!piece.trim()) return piece;
      // Tool arguments are JSON, and so is an answer that starts like an
      // object: originals go in escaped, so the assembled text still parses.
      const field = fieldOf(path);
      const json = STREAMED_JSON.has(field) || ((field === 'text' || field === 'content' || field === 'token') && piece.trimStart()[0] === '{');
      open = { path, restorer: buildStreamRestore(json ? escapeEntriesForJson(this.#entries) : this.#entries) };
      this.#open.set(key, open);
    }
    open.path = path;
    return open.restorer.push(piece);
  }

  chunk(message: Obj): Obj {
    const leaf = (value: unknown, path: Path): unknown =>
      typeof value === 'string' && STREAMED.has(fieldOf(path)) && (path[0] === 'content' || path[0] === 'tool_call_chunks' || path[0] === 'additional_kwargs')
        ? this.text(value, path)
        : mapStrings(value, this.#whole);
    let out = mapMessage(message, incoming(leaf)) as Obj;
    if (out !== message && Array.isArray(out.tool_call_chunks) && out.tool_call_chunks.length) {
      // A chunk parses its tool calls from the pieces it holds.
      const { tool_calls, invalid_tool_calls } = create(message, { content: '', tool_call_chunks: out.tool_call_chunks });
      out = copyMessage(out, { tool_calls, invalid_tool_calls });
    }
    this.last = out;
    return out;
  }

  /** One chunk for every text whose end was held back as the possible start of a placeholder. */
  tails(): Array<{ text: string; message: Obj | undefined }> {
    const out: Array<{ text: string; message: Obj | undefined }> = [];
    let token = '';
    for (const { path, restorer } of this.#open.values()) {
      const tail = restorer.flush();
      if (!tail) continue;
      if (path[0] === 'token') {
        token = tail;
        continue;
      }
      const fields = path.reduceRight<unknown>((inner, step) => {
        if (typeof step === 'string') return { [step]: inner };
        if (typeof inner === 'string') return [inner];
        const { index, id, type } = step;
        return [{ ...(type !== undefined && { type }), ...(index !== undefined ? { index } : id !== undefined && { id }), ...(inner as Obj) }];
      }, tail) as Obj;
      const last = this.last!;
      out.push({ text: '', message: create(last, { content: Array.isArray(last.content) ? [] : '', id: last.id, ...fields }) });
    }
    // The plain token repeats the text of the chunk that comes with it.
    if (token && out[0]) out[0].text = token;
    else if (token) out.push({ text: token, message: undefined });
    return out;
  }
}

/** A new message of the same class. */
function create(message: Obj, fields: Obj): Obj {
  return new (message.constructor as new (fields: Obj) => Obj)(fields);
}

/** The callback handler gave its copy the id it goes by; the message it stands for gets it too. */
function shareId(copy: unknown, message: unknown): void {
  if (!isObj(copy) || !isObj(message) || copy === message || copy.id === message.id) return;
  message.id = copy.id;
  if (isObj(message.lc_kwargs)) message.lc_kwargs.id = copy.id;
}

interface LLMResult {
  generations?: Obj[][] | undefined;
}

/** Methods of a model that return another one, or a chain that starts with it. */
const MAKES_MODEL = new Set([
  'bindTools', 'bind', 'withConfig', 'withRetry', 'withFallbacks', 'withListeners', 'withStructuredOutput', 'pipe', '_getModelInstance',
]);
/**
 * Methods that call other methods of the model. They run on the wrapped one, so
 * those calls are covered and a parser at the end of a chain gets real values.
 */
const ON_WRAPPED = new Set([
  'withStructuredOutput', 'pipe', 'batch', 'stream', 'transform', 'streamLog', '_streamLog', 'generatePrompt',
]);

/** Redacts and restores for one model call, with a vault that lives as long as the call. */
class ModelCall {
  readonly #vault: Vault;
  /** Messages this call redacted with what they held, and the content of its system message, which LangChain copies. */
  readonly #redacted = new WeakMap<object, unknown>();
  readonly #redactedContent: unknown[] = [];
  readonly #handlers = new Map<unknown, Obj>();
  /** Handlers and models that already restore, so none is wrapped twice. */
  readonly #restoring = new WeakSet<object>();
  #restorer: { size: number; text: (text: string) => string } | undefined;

  constructor(options: VaultOptions) {
    this.#vault = createVault(options);
  }

  get #restoreText(): (text: string) => string {
    if (this.#restorer?.size !== this.#vault.size) {
      this.#restorer = { size: this.#vault.size, text: buildJsonAwareRestore(this.#vault.entries()) };
    }
    return this.#restorer!.text;
  }

  /** Whether this call redacted the message and nobody edited it since. */
  #isDone(message: unknown): boolean {
    if (!isObj(message)) return false;
    if (this.#redacted.has(message)) return isSame(this.#redacted.get(message), contents(message));
    return message.type === 'system' && this.#redactedContent.some((content) => isSame(content, message.content));
  }

  /** Copies of the messages for the provider, redacted in one pass over all that are new to this call. */
  redact(messages: unknown[]): unknown[] {
    const done = messages.map((message) => this.#isDone(message));
    // A later middleware may have built on redacted text. Back to the real
    // values first, so no placeholder ends up inside another one.
    const open = messages.map((message, i) => (done[i] ? message : this.restoreMessage(message)));
    const each = (next: (value: unknown, field: string) => unknown): unknown[] =>
      open.map((message, i) => (done[i] ? message : mapMessage(message, outgoing(next))));

    // Each value sits under the field it came from, so rules by name still
    // apply. The second walk takes the redacted values in the same order.
    const values: Obj[] = [];
    each((value, field) => {
      values.push({ [field]: value });
      return value;
    });
    const { size } = this.#vault;
    let redacted = values.length ? this.#vault.redact(values) : values;
    // The names inside a value, which `redact` leaves alone.
    const names = new Set<string>();
    for (const value of values) mapNames(Object.values(value), (name) => (names.add(name), name));
    if (names.size) {
      const before = this.#vault.size;
      const renamed = this.#vault.redact(Object.fromEntries([...names].map((name, i) => [i, name])));
      const byName = new Map([...names].map((name, i) => [name, renamed[i]!]));
      if (this.#vault.size > before) redacted = hideKnown(this.#vault, redacted);
      redacted = redacted.map((value) => mapObject(value, (item) => mapNames(item, (name) => byName.get(name)!)));
    }
    let at = 0;
    let out = each((_value, field) => redacted[at++]![field]);
    // What was found just now is hidden in the messages redacted before it too.
    if (this.#vault.size > size) {
      const hide = outgoing((value) => mapNames(hideKnown(this.#vault, value), (name) => hideKnown(this.#vault, name)));
      out = out.map((message, i) => (done[i] ? mapMessage(message, hide) : message));
    }
    for (const message of out) {
      if (!isObj(message)) continue;
      this.#redacted.set(message, snapshot(contents(message)));
      if (message.type === 'system') this.#redactedContent.push(snapshot(message.content));
    }
    return out;
  }

  restoreMessage<T>(message: T): T {
    if (!this.#vault.size) return message;
    return mapMessage(message, incoming((value) => mapStrings(value, this.#restoreText))) as T;
  }

  /** What the agent gets back: a message, or messages with the structured response parsed from them. */
  restoreResponse(response: unknown): unknown {
    if (!isObj(response) || !this.#vault.size) return response;
    if ('structuredResponse' in response && Array.isArray(response.messages)) {
      return {
        ...response,
        structuredResponse: mapStrings(response.structuredResponse, this.#restoreText),
        messages: response.messages.map((message) => this.restoreMessage(message)),
      };
    }
    return 'content' in response ? this.restoreMessage(response) : response;
  }

  /**
   * The model with this call around it: whatever reaches it is redacted, and
   * its reply is restored before the agent parses structured output from it.
   * LangChain binds the tools after the middleware ran, and a later middleware
   * may ask this model something of its own, so what is made from it is wrapped
   * too.
   */
  wrapModel(model: unknown): unknown {
    if (!isObj(model) || this.#restoring.has(model)) return model;
    const wrapped: Obj = new Proxy(model, {
      get: (target, prop) => {
        const value: unknown = Reflect.get(target, prop, target);
        if (prop === 'bound') return this.wrapModel(value);
        // A sequence such as prompt then model: its steps are bound one by one.
        if (prop === 'steps' && Array.isArray(value)) {
          return value.map((step) => (isObj(step) && ('bindTools' in step || 'bound' in step) ? this.wrapModel(step) : step));
        }
        if (typeof value !== 'function' || prop === 'constructor') return value;
        const method = value as Method;
        if (prop === 'invoke') return (input: unknown, config?: unknown) => this.#invoke(target, method, input, config);
        if (prop === '_streamIterator') return (input: unknown, config?: unknown) => this.#stream(target, method, input, config);
        if (prop === 'generate') return (lists: unknown[][], ...rest: unknown[]) => this.#generate(target, method, lists, rest);
        // The typed events go to the provider on a way of their own. They are not restored.
        if (prop === 'streamEvents' || prop === 'streamV2') {
          return (input: unknown, config?: unknown, ...rest: unknown[]) => method.call(wrapped, ...this.#request(input, config), ...rest);
        }
        const self = typeof prop === 'string' && ON_WRAPPED.has(prop) ? wrapped : target;
        if (typeof prop !== 'string' || !MAKES_MODEL.has(prop)) return method.bind(self);
        return (...args: unknown[]) => {
          const next = method.apply(self, args);
          return next instanceof Promise ? next.then((made) => this.wrapModel(made)) : this.wrapModel(next);
        };
      },
    });
    this.#restoring.add(wrapped);
    return wrapped;
  }

  /** The input of a model, redacted, and the config it runs with. */
  #request(input: unknown, config: unknown): [unknown, unknown] {
    const list = Array.isArray(input) ? input
      : isObj(input) && typeof input.toChatMessages === 'function' ? (input.toChatMessages as () => unknown[])()
        : [input];
    const redacted = this.redact(list);
    return [
      list.length === 1 && list[0] === input ? redacted[0] : redacted,
      isObj(config) && config.callbacks ? { ...config, callbacks: this.wrapCallbacks(config.callbacks) } : config,
    ];
  }

  #reply(reply: unknown): unknown {
    return isObj(reply) && 'content' in reply ? this.restoreMessage(reply) : mapStrings(reply, this.#restoreText);
  }

  async #invoke(model: Obj, invoke: Method, input: unknown, config: unknown): Promise<unknown> {
    return this.#reply(await invoke.apply(model, this.#request(input, config)));
  }

  async *#stream(model: Obj, stream: Method, input: unknown, config: unknown): AsyncGenerator<unknown> {
    const request = this.#request(input, config);
    const reply = this.#newReply();
    for await (const chunk of stream.apply(model, request) as AsyncIterable<unknown>) {
      yield isObj(chunk) && 'content' in chunk ? reply.chunk(chunk) : mapStrings(chunk, this.#restoreText);
    }
    for (const { message } of reply.tails()) if (message) yield message;
  }

  async #generate(model: Obj, generate: Method, lists: unknown[][], rest: unknown[]): Promise<unknown> {
    return this.#restoreResult(await generate.call(model, lists.map((list) => this.redact(list)), ...rest) as LLMResult);
  }

  #newReply(): ReplyStream {
    return new ReplyStream(this.#vault.entries(), this.#restoreText);
  }

  #restoreResult(output: LLMResult): LLMResult {
    const generations = output.generations?.map((list) => list.map((generation) => ({
      ...generation,
      ...(typeof generation.text === 'string' && { text: this.#restoreText(generation.text) }),
      ...(isObj(generation.message) && { message: this.restoreMessage(generation.message) }),
    } as Obj)));
    return { ...output, generations };
  }

  /**
   * The callbacks with every handler that streams to the caller replaced by
   * one that restores: `streamMode: 'messages'`, `streamEvents` and
   * `streamLog`. Loggers and tracers stay as they are and see placeholders.
   */
  wrapCallbacks(callbacks: unknown): unknown {
    const wrap = (handler: unknown): unknown => this.#wrapHandler(handler);
    if (Array.isArray(callbacks)) return callbacks.map(wrap);
    if (!isObj(callbacks) || !Array.isArray(callbacks.handlers)) return callbacks;
    const copy = Object.assign(Object.create(Object.getPrototypeOf(callbacks) as object | null) as Obj, callbacks);
    copy.handlers = callbacks.handlers.map(wrap);
    if (Array.isArray(callbacks.inheritableHandlers)) copy.inheritableHandlers = callbacks.inheritableHandlers.map(wrap);
    return copy;
  }

  #wrapHandler(handler: unknown): unknown {
    if (!isObj(handler) || this.#restoring.has(handler) || !(handler.lc_prefer_streaming || handler.lc_prefer_chat_model_stream_events)) return handler;
    const known = this.#handlers.get(handler);
    if (known) return known;

    const replies = new Map<unknown, ReplyStream>();
    const call = (name: string, ...args: unknown[]): unknown => (handler[name] as Method).apply(handler, args);
    const start = (name: string) => (llm: unknown, messages: unknown[][], ...rest: unknown[]) =>
      call(name, llm, messages.map((list) => list.map((message) => this.restoreMessage(message))), ...rest);

    const restoring: Record<string, (...args: never[]) => unknown> = {
      handleChatModelStart: start('handleChatModelStart'),
      _createRunForChatModelStart: start('_createRunForChatModelStart'),
      handleLLMNewToken: async (token: string, idx: unknown, runId: unknown, parentRunId: unknown, tags: unknown, fields?: { chunk?: Obj }) => {
        let reply = replies.get(runId);
        if (!reply) replies.set(runId, (reply = this.#newReply()));
        const chunk = fields?.chunk;
        const text = reply.text(token, ['token']);
        if (!chunk) return call('handleLLMNewToken', text, idx, runId, parentRunId, tags, fields);
        // The model joins its chunks into the reply, so only copies are restored.
        const copy: Obj = Object.assign(Object.create(Object.getPrototypeOf(chunk) as object | null) as Obj, chunk, { text });
        if (isObj(chunk.message)) copy.message = reply.chunk(chunk.message);
        await call('handleLLMNewToken', text, idx, runId, parentRunId, tags, { ...fields, chunk: copy });
        shareId(copy.message, chunk.message);
        return undefined;
      },
      handleLLMEnd: async (output: LLMResult, runId: unknown, parentRunId: unknown, tags: unknown, ...rest: unknown[]) => {
        for (const { text, message } of replies.get(runId)?.tails() ?? []) {
          await call('handleLLMNewToken', text, { prompt: 0, completion: 0 }, runId, parentRunId, tags, message && { chunk: { text, message } });
        }
        replies.delete(runId);
        const restored = this.#restoreResult(output);
        await call('handleLLMEnd', restored, runId, parentRunId, tags, ...rest);
        restored.generations?.forEach((list, i) => list.forEach((generation, j) => shareId(generation.message, output.generations![i]![j]!.message)));
      },
      handleLLMError: (error: unknown, runId: unknown, ...rest: unknown[]) => {
        replies.delete(runId);
        return call('handleLLMError', error, runId, ...rest);
      },
      // The typed events of `streamEvents` v3, which LangGraph is removing: the
      // handler sends the restored message in one piece when the call ends.
      handleChatModelStreamEvent: () => undefined,
    };
    const wrapped = new Proxy(handler, {
      get: (target, prop) => {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== 'function' || prop === 'constructor') return value;
        return typeof prop === 'string' && Object.prototype.hasOwnProperty.call(restoring, prop) ? restoring[prop] : (value as Method).bind(target);
      },
    });
    this.#handlers.set(handler, wrapped);
    this.#restoring.add(wrapped);
    return wrapped;
  }
}

/**
 * The run configuration of the node this runs in, which LangChain hands to the
 * model. It publishes it under these global symbols for every copy of the
 * library in the process. Undefined where there is no AsyncLocalStorage.
 */
function currentRunConfig(): Obj | undefined {
  const storage = (globalThis as Record<symbol, unknown>)[Symbol.for('ls:tracing_async_local_storage')] as { getStore?: () => { extra?: Record<symbol, unknown> } | undefined } | undefined;
  const config = storage?.getStore?.()?.extra?.[Symbol.for('lc:child_config')];
  return isObj(config) ? config : undefined;
}

/**
 * A LangChain agent middleware that keeps secrets and personal data away from
 * the model provider:
 *
 *   createAgent({ model, tools, middleware: [flareRedactMiddleware({ enable: ['pii'] })] })
 *
 * The system prompt, every message, earlier tool calls and tool results are
 * redacted to opaque placeholders for the call. Text, tool calls and structured
 * output are restored in the reply and in the stream, including placeholders
 * split across chunks, so tools run with the real values. Reasoning keeps its
 * placeholders. Images, encoded files, media URLs and ids are passed through
 * unchanged. List it first. Takes the same options as `wrapOpenAI`.
 */
export function flareRedactMiddleware(opts: VaultOptions = {}): FlareRedactAgentMiddleware {
  const vaultOptions = perCallVaultOptions(opts);
  // Fail at setup, not on the first request, when a preset or detector option is wrong.
  createVault(vaultOptions);

  const middleware: FlareRedactAgentMiddleware = {
    name: 'flareRedactMiddleware',
    async wrapModelCall(request, handler) {
      const call = new ModelCall(vaultOptions);
      const { model, messages, systemMessage, systemPrompt, modelSettings } = request as typeof request & Obj;
      const system = systemMessage ?? systemPrompt;
      const settings = isObj(modelSettings) ? modelSettings : {};
      const [redactedSystem, ...rest] = call.redact([system, ...USER_SETTINGS.map((name) => settings[name]), ...messages]);
      const users = rest.splice(0, USER_SETTINGS.length);
      const next = { ...request, model: call.wrapModel(model), messages: rest };
      if (users.some((user, i) => user !== settings[USER_SETTINGS[i]!])) {
        const changed = USER_SETTINGS.map((name, i): [string, unknown] => [name, users[i]]).filter(([, user]) => user !== undefined);
        (next as Obj).modelSettings = { ...settings, ...Object.fromEntries(changed) };
      }
      // LangChain takes a changed system message or a changed prompt, not both.
      if (redactedSystem !== system) (next as Obj)[systemMessage ? 'systemMessage' : 'systemPrompt'] = redactedSystem;

      // The model gets its callbacks from here. Replacing them here too covers
      // a model that a later middleware puts in place of this one.
      const config = currentRunConfig();
      const callbacks = config?.callbacks;
      if (config && callbacks) config.callbacks = call.wrapCallbacks(callbacks);
      try {
        return call.restoreResponse(await handler(next)) as never;
      } finally {
        if (config && callbacks) config.callbacks = callbacks;
      }
    },
  };
  // What createMiddleware marks its result with.
  return Object.assign(middleware, { [Symbol.for('AgentMiddleware')]: true });
}
