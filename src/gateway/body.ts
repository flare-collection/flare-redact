/**
 * Body handling: which parts of a payload get redacted, and how the originals
 * come back.
 *
 * Two things here are worth reading before changing anything.
 *
 * **Path selection.** Redacting an entire request body is the safe default, but
 * for a chat completion it also rewrites the model name and the tool schema.
 * `messages[*].content` says "only the parts a human typed", which keeps the
 * request semantically intact.
 *
 * **Streamed restoration.** A placeholder can be split across two chunks of a
 * stream, and it always lands inside a JSON string. The incremental restorer
 * handles the split; escaping the *original* for a JSON string context handles
 * the quote in `O'Brien "Bob" Smith` that would otherwise produce a body the
 * client cannot parse.
 */

import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from 'node:zlib';
import * as zlib from 'node:zlib';

import { buildRestore, buildStreamRestore, type IncrementalRestorer, type Vault } from '../index.js';
import { escapeEntriesForJson } from '../vault.js';
import { mapGraph, PathHit } from '../graph.js';

export type PathSegment =
  | { kind: 'key'; name: string }
  | { kind: 'index'; index: number }
  | { kind: 'anyIndex' }
  | { kind: 'anyKey' };

export type ParsedPath = PathSegment[];

export class PathSyntaxError extends Error {
  constructor(path: string, detail: string) {
    super(`invalid body path ${JSON.stringify(path)}: ${detail}`);
    this.name = 'PathSyntaxError';
  }
}

/**
 * Parse `messages[*].content` into segments. Supported: dotted keys, `*` for any
 * key, `[n]` for one index, `[*]` for every element.
 */
export function parsePath(path: string): ParsedPath {
  const segments: ParsedPath = [];
  let index = 0;
  const readName = (): string => {
    const start = index;
    while (index < path.length && path[index] !== '.' && path[index] !== '[') index++;
    return path.slice(start, index);
  };

  while (index < path.length) {
    if (path[index] === '.') {
      index++;
      continue;
    }
    if (path[index] === '[') {
      const close = path.indexOf(']', index);
      if (close < 0) throw new PathSyntaxError(path, 'unclosed "["');
      const inner = path.slice(index + 1, close);
      if (inner === '*') {
        segments.push({ kind: 'anyIndex' });
      } else if (/^\d+$/.test(inner)) {
        segments.push({ kind: 'index', index: Number(inner) });
      } else {
        throw new PathSyntaxError(path, `"[${inner}]" must be a number or "*"`);
      }
      index = close + 1;
      continue;
    }
    const name = readName();
    if (!name) throw new PathSyntaxError(path, 'empty path segment');
    segments.push(name === '*' ? { kind: 'anyKey' } : { kind: 'key', name });
  }

  if (!segments.length) throw new PathSyntaxError(path, 'path is empty');
  return segments;
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Apply `transform` to every node matching `segments`, returning a new value.
 * Untouched branches keep their identity, so a large payload with one redacted
 * field is not deep-cloned.
 */
export function transformAtPath(value: unknown, segments: ParsedPath, transform: (node: unknown) => unknown): unknown {
  if (!segments.length) return transform(value);
  const [head, ...rest] = segments as [PathSegment, ...PathSegment[]];

  if (head.kind === 'key' || head.kind === 'anyKey') {
    if (!isPlainObject(value)) return value;
    const keys = head.kind === 'key' ? (head.name in value ? [head.name] : []) : Object.keys(value);
    if (!keys.length) return value;
    const out: Record<string, unknown> = { ...value };
    let changed = false;
    for (const key of keys) {
      const next = transformAtPath(value[key], rest, transform);
      if (next !== value[key]) changed = true;
      out[key] = next;
    }
    return changed ? out : value;
  }

  if (!Array.isArray(value)) return value;
  const indexes = head.kind === 'index' ? (head.index < value.length ? [head.index] : []) : value.map((_, i) => i);
  if (!indexes.length) return value;
  const out = value.slice();
  let changed = false;
  for (const position of indexes) {
    const next = transformAtPath(value[position], rest, transform);
    if (next !== value[position]) changed = true;
    out[position] = next;
  }
  return changed ? out : value;
}

/** Apply `transform` at each of `paths`, in order. */
export function transformAtPaths(value: unknown, paths: ParsedPath[], transform: (node: unknown) => unknown): unknown {
  return paths.reduce((current, path) => transformAtPath(current, path, transform), value);
}

/**
 * Request fields that hold a JSON Schema: tool parameters and structured output
 * formats. Their member names describe fields instead of holding values, so a
 * property called `password` is the definition of a field, not a password.
 * When the whole body is redacted, every string inside them is still scanned,
 * but the sensitive-key rule is not applied, which keeps the schema valid for
 * the provider.
 */
export const SCHEMA_PATHS: ParsedPath[] = [
  'tools[*].function.parameters', // OpenAI Chat Completions
  'functions[*].parameters', // OpenAI legacy functions
  'tools[*].parameters', // OpenAI Responses
  'tools[*].input_schema', // Anthropic Messages
  'tools[*].inputSchema', // MCP tool definitions
  'tools[*].functionDeclarations[*].parameters', // Gemini
  'tools[*].functionDeclarations[*].parametersJsonSchema',
  'tools[*].function_declarations[*].parameters',
  'response_format.json_schema.schema', // OpenAI structured outputs
  'text.format.schema', // OpenAI Responses structured outputs
  'generationConfig.responseSchema', // Gemini
  'generationConfig.responseJsonSchema',
  'generation_config.response_schema',
].map(parsePath);

/** Every string in a schema redacted on its own, so member names give no key context. */
function redactSchemaStrings(redact: <T>(value: T) => T) {
  return (node: unknown): unknown => new PathHit(mapGraph(node, (text) => redact(text)));
}

const JSON_TYPE = /^application\/(?:[\w.+-]+\+)?json\b/i;
const FORM_TYPE = /^application\/x-www-form-urlencoded\b/i;
const TEXT_TYPE = /^text\/(?!event-stream)/i;
const MULTIPART_TYPE = /^multipart\/[\w.+-]+/i;
const NDJSON_TYPE = /^application\/(?:x-)?(?:ndjson|jsonl|jsonlines|x-jsonlines)\b/i;
/** Parts of a multipart body that are media, never text, whatever their bytes. */
const MEDIA_TYPE = /^(?:audio|image|video|font)\//i;

export const isJsonType = (contentType: string): boolean => JSON_TYPE.test(contentType);
export const isFormType = (contentType: string): boolean => FORM_TYPE.test(contentType);
export const isTextType = (contentType: string): boolean => TEXT_TYPE.test(contentType);
export const isMultipartType = (contentType: string): boolean => MULTIPART_TYPE.test(contentType);
export const isEventStream = (contentType: string): boolean => /^text\/event-stream\b/i.test(contentType);
export const isNdjsonStream = (contentType: string): boolean => NDJSON_TYPE.test(contentType);

/**
 * The deepest nesting of objects and arrays the gateway reads in a JSON body.
 * Real LLM payloads, JSON schemas included, stay far below it; a body past it
 * is refused rather than walked until the stack runs out.
 */
export const MAX_JSON_DEPTH = 512;

/**
 * A request body the gateway refuses to forward: nesting past
 * `MAX_JSON_DEPTH`, a content encoding or multipart framing it cannot read.
 * `status` is the HTTP answer that says so.
 */
export class BodyRefusedError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
    this.name = 'BodyRefusedError';
  }
}

/** True when `text` nests objects and arrays deeper than `limit`. Strings are skipped. */
export function jsonDepthExceeds(text: string, limit: number = MAX_JSON_DEPTH): boolean {
  let depth = 0;
  let inString = false;
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (inString) {
      if (code === 92) index++;
      else if (code === 34) inString = false;
    } else if (code === 34) {
      inString = true;
    } else if (code === 123 || code === 91) {
      if (++depth > limit) return true;
    } else if (code === 125 || code === 93) {
      depth--;
    }
  }
  return false;
}

/** `JSON.parse`, refusing a document nested deeper than `MAX_JSON_DEPTH` first. */
export function parseJsonBounded(text: string): unknown {
  if (jsonDepthExceeds(text)) {
    throw new BodyRefusedError(413, 'ERR_JSON_TOO_DEEP', `JSON nests deeper than ${MAX_JSON_DEPTH} levels`);
  }
  return JSON.parse(text);
}

const keySegment = (key: string): string => `/${JSON.stringify(key)}`;
const indexSegment = (index: number): string => `[${index}]`;

/**
 * The source text of every number in a valid JSON document that `JSON.parse`
 * and `JSON.stringify` would not give back as written (`12345678901234567890`,
 * `1.0`, `1e5`), keyed by its path. Undefined when every number round-trips.
 */
function numberSources(text: string): Map<string, string> | undefined {
  let sources: Map<string, string> | undefined;
  const path: string[] = [];
  let index = 0;
  const space = (): void => {
    for (let code = text.charCodeAt(index); code === 32 || code === 9 || code === 10 || code === 13; code = text.charCodeAt(++index));
  };
  const string = (): string => {
    const start = index++;
    while (index < text.length && text.charCodeAt(index) !== 34) index += text.charCodeAt(index) === 92 ? 2 : 1;
    index++;
    return text.slice(start, index);
  };
  const value = (): void => {
    space();
    const code = text.charCodeAt(index);
    if (code === 123 || code === 91) {
      const object = code === 123;
      index++;
      space();
      if (text.charCodeAt(index) === (object ? 125 : 93)) {
        index++;
        return;
      }
      for (let position = 0; ; position++) {
        if (object) {
          space();
          const key = JSON.parse(string()) as string;
          space();
          index++; // the colon
          path.push(keySegment(key));
        } else {
          path.push(indexSegment(position));
        }
        value();
        path.pop();
        space();
        if (text.charCodeAt(index++) !== 44) return; // not a comma: the closing bracket
      }
    }
    if (code === 34) {
      string();
      return;
    }
    const start = index;
    while (index < text.length && !/[\s,\]}]/.test(text[index]!)) index++;
    const token = text.slice(start, index);
    if (/^-?\d/.test(token) && String(Number(token)) !== token) (sources ??= new Map()).set(path.join(''), token);
  };
  value();
  return sources;
}

/**
 * `JSON.stringify(value)`, except that a number still equal to the one parsed
 * from `sources` is written with its source text, so `12345678901234567890`
 * stays exactly that and does not become `12345678901234567000`.
 */
function stringifyKeepingNumbers(value: unknown, sources: Map<string, string> | undefined): string {
  if (!sources) return JSON.stringify(value);
  const walk = (node: unknown, path: string): string | undefined => {
    if (typeof node === 'number') {
      const source = sources.get(path);
      return source !== undefined && Number(source) === node ? source : JSON.stringify(node);
    }
    if (node === null || typeof node !== 'object' || typeof (node as { toJSON?: unknown }).toJSON === 'function') {
      return JSON.stringify(node);
    }
    if (Array.isArray(node)) {
      return `[${node.map((item, position) => walk(item, path + indexSegment(position)) ?? 'null').join(',')}]`;
    }
    const members: string[] = [];
    for (const [key, child] of Object.entries(node)) {
      const written = walk(child, path + keySegment(key));
      if (written !== undefined) members.push(`${JSON.stringify(key)}:${written}`);
    }
    return `{${members.join(',')}}`;
  };
  return walk(value, '') ?? '';
}

/**
 * Serialise a JSON document after redaction or restoration. When nothing in it
 * changed, the source text comes back as it was, byte for byte; when something
 * did, numbers keep their source text.
 */
function rewriteJson(source: string, before: unknown, after: unknown): string {
  const written = JSON.stringify(after);
  if (written === JSON.stringify(before)) return source;
  const sources = numberSources(source);
  return sources ? stringifyKeepingNumbers(after, sources) : written;
}

/** A body sent as text, with no type or the wrong one, that is really a JSON object or array. */
function looksLikeJson(raw: string): boolean {
  const first = /\S/.exec(raw)?.[0];
  return first === '{' || first === '[';
}

export interface BodyRedactionOptions {
  contentType: string;
  paths?: ParsedPath[];
  /** Also handle form bodies and plain text, not just JSON. */
  nonJson: boolean;
  /** Redact a parsed value or a string. */
  redact: <T>(value: T) => T;
  /**
   * Replace only what `redact` has already found. Where a body is redacted one
   * part at a time (paths, form fields, multipart), this runs over the parts
   * again, so a value found in a later one is hidden in the earlier ones too.
   */
  hide?: <T>(value: T) => T;
}

export interface BodyRedactionResult {
  /** The body to forward: `raw` itself when redaction changed nothing. */
  body: string;
  /** True when the body was actually inspected — false means it passed through. */
  handled: boolean;
  /** The parsed body, when it was JSON, so the caller can scan it without reparsing. */
  parsed?: unknown;
  /** The body as it arrived, parsed, when it was JSON. */
  source?: unknown;
}

function redactJson(raw: string, parsed: unknown, paths: ParsedPath[] | undefined, redact: <T>(value: T) => T): BodyRedactionResult {
  const next = paths?.length
    ? transformAtPaths(parsed, paths, (node) => redact(node))
    : redact(transformAtPaths(parsed, SCHEMA_PATHS, redactSchemaStrings(redact)));
  return { body: rewriteJson(raw, parsed, next), handled: true, parsed: next, source: parsed };
}

/**
 * Redact a request body.
 *
 * A body that is a JSON object or array is redacted as JSON whatever its
 * Content-Type says: `fetch` labels a string body `text/plain`, and some
 * clients send none, and neither may carry a prompt past the gateway.
 *
 * A body that claims to be JSON but does not parse is redacted as text rather
 * than forwarded untouched: the client's framing is already broken, and the
 * failure mode that matters is leaking, not mangling.
 *
 * A JSON document nested deeper than `MAX_JSON_DEPTH` throws
 * `BodyRefusedError`. Numbers keep their source text, and a body that nothing
 * was redacted in comes back as the same string.
 */
export function redactBody(raw: string, options: BodyRedactionOptions): BodyRedactionResult {
  const { contentType, paths, hide } = options;
  const result = redactParts(raw, options);
  const inParts = paths?.length || isFormType(contentType) || isMultipartType(contentType);
  if (!hide || !inParts || result.body === raw) return result;
  const again = redactParts(result.body, { ...options, redact: hide });
  return { ...result, body: again.body, ...('parsed' in again && { parsed: again.parsed }) };
}

function redactParts(raw: string, options: BodyRedactionOptions): BodyRedactionResult {
  const { contentType, paths, nonJson, redact } = options;

  if (isJsonType(contentType)) {
    let parsed: unknown;
    try {
      parsed = parseJsonBounded(raw);
    } catch (error) {
      if (error instanceof BodyRefusedError) throw error;
      return { body: redact(raw), handled: true };
    }
    return redactJson(raw, parsed, paths, redact);
  }

  if (isMultipartType(contentType)) {
    const bytes = Buffer.from(raw, 'utf8');
    const result = redactMultipart(bytes, contentType, redact);
    return { body: result.body === bytes ? raw : result.body.toString('utf8'), handled: true };
  }

  if (looksLikeJson(raw)) {
    let parsed: unknown;
    let isJson = true;
    try {
      parsed = parseJsonBounded(raw);
    } catch (error) {
      if (error instanceof BodyRefusedError) throw error;
      isJson = false;
    }
    if (isJson) return redactJson(raw, parsed, paths, redact);
  }

  if (!nonJson) return { body: raw, handled: false };

  if (isFormType(contentType)) {
    const params = new URLSearchParams(raw);
    const out = new URLSearchParams();
    let changed = false;
    for (const [key, value] of params) {
      const next = redact(value);
      if (next !== value) changed = true;
      out.append(key, next);
    }
    return { body: changed ? out.toString() : raw, handled: true };
  }

  if (isTextType(contentType) || !contentType) {
    return { body: redact(raw), handled: true };
  }

  return { body: raw, handled: false };
}

export interface RequestBodyResult {
  /** The bytes to forward: the very `raw` buffer when nothing was redacted. */
  body: Buffer;
  /** False when `body` is the input, byte for byte. */
  changed: boolean;
  /** What was inspected, for an audit scan: the parsed JSON, the text, or a multipart body's text parts. */
  inspected: unknown;
  /** The body as it arrived, parsed, when it was JSON. */
  json?: unknown;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const UTF8_LOSSY = new TextDecoder('utf-8', { ignoreBOM: true });

/** The text of `bytes` when they are valid UTF-8, else undefined. */
function utf8(bytes: Buffer): string | undefined {
  try {
    return UTF8.decode(bytes);
  } catch {
    return undefined;
  }
}

/**
 * Redact a request body as the bytes it arrived as. A body that nothing was
 * redacted in, binary or not, is forwarded as the same buffer, so an audio
 * upload or a Latin-1 text keeps every byte. Multipart bodies are redacted
 * part by part: a text part as text (or JSON), a binary part left as it is.
 */
export function redactRequestBody(raw: Buffer, options: BodyRedactionOptions): RequestBodyResult {
  if (isMultipartType(options.contentType)) {
    const result = redactMultipart(raw, options.contentType, options.redact);
    const changed = result.body !== raw;
    const body = changed && options.hide ? redactMultipart(result.body, options.contentType, options.hide).body : result.body;
    return { body, changed, inspected: result.texts };
  }
  // Text that is not valid UTF-8 is read leniently: the scan still sees the
  // ASCII in it, and if nothing is redacted the original bytes go on.
  const text = utf8(raw) ?? UTF8_LOSSY.decode(raw);
  const result = redactBody(text, options);
  const inspected = result.source !== undefined ? result.source : text;
  const json = result.source !== undefined ? { json: result.source } : {};
  if (result.body === text) return { body: raw, changed: false, inspected, ...json };
  return { body: Buffer.from(result.body, 'utf8'), changed: true, inspected, ...json };
}

/** A parameter of a header value, such as `boundary` in a Content-Type. */
function headerParameter(value: string, name: string): string | undefined {
  const match = new RegExp(`;\\s*${name}\\s*=\\s*(?:"((?:[^"\\\\]|\\\\.)*)"|([^;\\s]+))`, 'i').exec(value);
  if (!match) return undefined;
  return match[1] !== undefined ? match[1].replace(/\\(.)/g, '$1') : match[2];
}

const CRLF = Buffer.from('\r\n');
const HEADER_END = Buffer.from('\r\n\r\n');

/**
 * Redact the parts of a `multipart/*` body. A part whose bytes are UTF-8 text
 * (form fields, a JSONL upload) is redacted as text, or as JSON when it is
 * JSON; a media part or one that is not valid UTF-8 (audio, images) is left
 * exactly as it came. Framing the gateway cannot read is refused, never
 * forwarded unscanned.
 */
function redactMultipart(raw: Buffer, contentType: string, redact: <T>(value: T) => T): { body: Buffer; texts: string[] } {
  const boundary = headerParameter(contentType, 'boundary');
  if (!boundary) throw new BodyRefusedError(400, 'ERR_BAD_MULTIPART', 'a multipart body needs a boundary parameter');
  const refuse = (detail: string): never => {
    throw new BodyRefusedError(400, 'ERR_BAD_MULTIPART', `the multipart body cannot be read: ${detail}`);
  };
  const dash = Buffer.from(`--${boundary}`);
  const delimiter = Buffer.concat([CRLF, dash]);
  const texts: string[] = [];

  // The first boundary may start the body or follow a preamble.
  let at = raw.subarray(0, dash.length).equals(dash) ? 0 : raw.indexOf(delimiter);
  if (at < 0) refuse('no boundary');
  if (at > 0) at += CRLF.length;
  const pieces: Buffer[] = [raw.subarray(0, at)];
  let changed = false;
  for (;;) {
    // `at` points at `--boundary`.
    let cursor = at + dash.length;
    if (raw[cursor] === 45 && raw[cursor + 1] === 45) {
      pieces.push(raw.subarray(at)); // the closing boundary and the epilogue
      break;
    }
    const lineEnd = raw.indexOf(CRLF, cursor);
    if (lineEnd < 0) refuse('a boundary line does not end');
    cursor = lineEnd + CRLF.length;
    const next = raw.indexOf(delimiter, cursor);
    if (next < 0) refuse('no closing boundary');
    pieces.push(raw.subarray(at, cursor));
    const part = raw.subarray(cursor, next);
    // A part with no headers starts with the blank line itself.
    const bare = part.subarray(0, CRLF.length).equals(CRLF);
    const headerEnd = bare ? 0 : part.indexOf(HEADER_END);
    if (headerEnd < 0) refuse('a part has no blank line after its headers');
    const bodyStart = bare ? CRLF.length : headerEnd + HEADER_END.length;
    const headers = new Map<string, string>();
    for (const line of part.subarray(0, headerEnd).toString('latin1').split('\r\n')) {
      const colon = line.indexOf(':');
      if (colon > 0) headers.set(line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim());
    }
    const content = part.subarray(bodyStart);
    const partType = headers.get('content-type') ?? '';
    const transfer = (headers.get('content-transfer-encoding') ?? '').toLowerCase();
    if (transfer && !['7bit', '8bit', 'binary'].includes(transfer)) {
      throw new BodyRefusedError(415, 'ERR_UNSUPPORTED_ENCODING', `a multipart part uses Content-Transfer-Encoding ${transfer}, which the gateway does not scan`);
    }
    let replacement = content;
    if (isMultipartType(partType)) {
      const inner = redactMultipart(content, partType, redact);
      texts.push(...inner.texts);
      replacement = inner.body;
    } else if (!MEDIA_TYPE.test(partType)) {
      const text = utf8(content);
      if (text !== undefined) {
        texts.push(text);
        let out: string;
        if (looksLikeJson(text)) {
          let parsed: unknown;
          let isJson = true;
          try {
            parsed = parseJsonBounded(text);
          } catch (error) {
            if (error instanceof BodyRefusedError) throw error;
            isJson = false;
          }
          out = isJson ? redactJson(text, parsed, undefined, redact).body : redact(text);
        } else {
          out = redact(text);
        }
        if (out !== text) replacement = Buffer.from(out, 'utf8');
      }
    }
    pieces.push(part.subarray(0, bodyStart), replacement);
    if (replacement !== content) changed = true;
    at = next + CRLF.length;
    pieces.push(CRLF);
  }
  return { body: changed ? Buffer.concat(pieces) : raw, texts };
}

const DECODERS: Record<string, (input: Buffer, options: zlib.ZlibOptions & zlib.BrotliOptions) => Buffer> = {
  gzip: gunzipSync,
  'x-gzip': gunzipSync,
  // `deflate` is meant to be zlib-wrapped, but some clients send it raw.
  deflate: (input, options) => {
    try {
      return inflateSync(input, options);
    } catch (error) {
      if ((error as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE') throw error;
      return inflateRawSync(input, options);
    }
  },
  br: brotliDecompressSync,
};
const zstd = (zlib as { zstdDecompressSync?: (input: Buffer, options: { maxOutputLength?: number }) => Buffer }).zstdDecompressSync;
if (zstd) DECODERS.zstd = zstd;

/**
 * Undo a request's `Content-Encoding` so the body can be scanned. Codings are
 * undone last first, and the output is capped at `maxBytes`, so a small
 * compressed body cannot expand past the limit an uncompressed one has. An
 * encoding the gateway cannot read is refused (415): a body it cannot read is
 * a body it cannot scan.
 */
export function decodeContentEncoding(raw: Buffer, header: string | string[] | undefined, maxBytes: number): Buffer {
  const codings = (Array.isArray(header) ? header.join(',') : header ?? '')
    .split(',')
    .map((coding) => coding.trim().toLowerCase())
    .filter((coding) => coding && coding !== 'identity');
  let body = raw;
  for (const coding of codings.reverse()) {
    const decode = DECODERS[coding];
    if (!decode) {
      throw new BodyRefusedError(415, 'ERR_UNSUPPORTED_ENCODING', `request Content-Encoding ${JSON.stringify(coding)} cannot be scanned; send it uncompressed or as gzip, deflate or br`);
    }
    try {
      body = decode(body, { maxOutputLength: maxBytes });
    } catch (error) {
      if ((error as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE' || error instanceof RangeError) {
        throw new BodyRefusedError(413, 'ERR_BODY_TOO_LARGE', `the decompressed request body exceeds ${maxBytes} bytes`);
      }
      throw new BodyRefusedError(400, 'ERR_BAD_ENCODING', `the request body is not valid ${coding}`);
    }
  }
  return body;
}

/**
 * Restore a buffered response body. JSON is restored structurally, which is
 * always correct; anything else is restored as text. A body with no
 * placeholder in it comes back as the same string, and numbers in JSON keep
 * their source text.
 */
export function restoreBody(raw: string, contentType: string, vault: Vault): string {
  if (isJsonType(contentType) || looksLikeJson(raw)) {
    // Too deep to walk: restore the text, escaped for the JSON strings the
    // placeholders sit in.
    if (jsonDepthExceeds(raw)) return buildRestore(jsonEscapedEntries(vault))(raw);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return vault.restore(raw);
    }
    return rewriteJson(raw, parsed, vault.restore(parsed));
  }
  return vault.restore(raw);
}

/**
 * Entries whose replacements are safe to splice into a JSON string literal.
 * `JSON.stringify(value).slice(1, -1)` is the escaped inner form of the string.
 */
export function jsonEscapedEntries(vault: Vault): Array<[string, string]> {
  return escapeEntriesForJson(vault.entries());
}

/**
 * A restorer for a streamed response. Placeholders survive chunk boundaries, and
 * `escape: 'json'` makes the substituted original safe inside the JSON frames
 * that every LLM streaming API emits.
 */
export function streamRestorer(vault: Vault, escape: 'json' | 'none'): IncrementalRestorer {
  return buildStreamRestore(escape === 'json' ? jsonEscapedEntries(vault) : vault.entries());
}
