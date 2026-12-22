/**
 * Frame-aware restoration for `text/event-stream` responses.
 *
 * LLM streaming APIs send one JSON object per SSE event, and the text the model
 * writes arrives in pieces inside those objects: `choices[].delta.content`,
 * `delta.partial_json`, a Responses API `delta`. Restoring the raw bytes of the
 * stream gets two things wrong. A placeholder split across two events is never
 * contiguous on the wire, so it is missed. And some of those strings are
 * themselves JSON (tool-call `arguments`, `partial_json`), so an original that
 * lands in them needs escaping for that inner JSON as well as for the frame.
 *
 * This parses each event, restores every string in its JSON with a restorer
 * per streamed field, escapes for the field's own JSON where the field is JSON,
 * and writes the event back with `JSON.stringify`, which escapes for the frame.
 * An event that nothing was restored in is passed on byte for byte.
 */

import { buildRestore, buildStreamRestore, type IncrementalRestorer, type Vault } from '../index.js';
import { buildJsonAwareRestore, escapeEntriesForJson } from '../vault.js';
import { jsonDepthExceeds } from './body.js';

export { requestsJsonOutput } from '../vault.js';

export interface SseRestoreOptions {
  /** The request asked for JSON output, so streamed answer text is JSON. */
  jsonOutput?: boolean;
  /**
   * The longest event held while waiting for its end. An upstream that never
   * ends an event makes push() throw instead of growing the buffer for ever.
   */
  maxEventChars?: number;
}

/**
 * A streamed event grew past `maxEventChars` before it ended. `emitted` holds
 * the restored events that completed in the same push, so a caller can still
 * send them before it ends the stream.
 */
export class SseEventTooLargeError extends RangeError {
  constructor(readonly maxEventChars: number, readonly emitted: string) {
    super(`a streamed event is longer than ${maxEventChars} characters`);
    this.name = 'SseEventTooLargeError';
  }
}

export interface SseRestorer {
  push(chunk: string): string;
  flush(): string;
}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Segment = string | number;

/** Streamed fields whose text is JSON: function-call arguments and partial tool input. */
const JSON_FIELDS = new Set(['arguments', 'partial_json']);
/** Streamed fields that carry the answer, which is JSON when the request asked for JSON. */
const ANSWER_FIELDS = new Set(['content', 'text', 'delta']);
/** Fields that tell parallel streams apart: choices, tool calls, content blocks, output items. */
const IDENTITY_FIELDS = ['index', 'output_index', 'content_index', 'item_id'] as const;
/**
 * One blank line ends an event. A line ends with CRLF, LF or a lone CR (the
 * SSE spec allows all three), so a CR is a line end only when no LF follows.
 */
const EVENT_END = /(?:\r\n|\r(?!\n)|\n)(?:\r\n|\r(?!\n)|\n)/;
const LINE_BREAK = /\r\n|\r|\n/;
/** Fields that say a choice or candidate has ended. */
const FINISH_FIELDS = ['finish_reason', 'finishReason'] as const;

const isObject = (value: Json): value is { [key: string]: Json } => typeof value === 'object' && value !== null && !Array.isArray(value);

interface Leaf {
  path: Segment[];
  value: string;
  /** Set for text that arrives in pieces across events. */
  stream?: { key: string; shape: string; json: boolean; tags: string[]; final: boolean };
}

interface Pending {
  restorer: IncrementalRestorer;
  shape: string;
  /** The identity tags (`#index=0`, ...) on the way to the field. */
  tags: string[];
  /** The last event that carried this field, to build a closing event from. */
  root: Json;
  path: Segment[];
  fieldLines: string[];
  eol: string;
}

/** Gemini streams the answer as `candidates[].content.parts[].text`, with no `delta`. */
const isGeminiText = (path: Segment[]): boolean =>
  path.length === 6 && path[0] === 'candidates' && typeof path[1] === 'number' && path[2] === 'content'
  && path[3] === 'parts' && typeof path[4] === 'number' && path[5] === 'text';

/** Ollama's native NDJSON stream: `message.content` (chat) or `response` (generate), and the thinking text. */
const isOllamaText = (path: Segment[]): boolean =>
  (path.length === 1 && (path[0] === 'response' || path[0] === 'thinking'))
  || (path.length === 2 && path[0] === 'message' && (path[1] === 'content' || path[1] === 'thinking'));

/**
 * The field's stream ends with this event: an NDJSON line with `done: true`, or
 * a choice or candidate that carries its finish reason.
 */
function endsStream(root: Json, path: Segment[]): boolean {
  if (isObject(root) && root.done === true) return true;
  let node: Json | undefined = root;
  for (const segment of path) {
    if (node === undefined || node === null || typeof node !== 'object') return false;
    const here: Json = node;
    if (isObject(here) && FINISH_FIELDS.some((field) => typeof here[field] === 'string' && here[field] !== '')) return true;
    node = (here as Record<string | number, Json>)[segment];
  }
  return false;
}

/**
 * Every string in an event's JSON, with the streamed ones keyed by field and
 * identity, and every identity tag the event carries.
 */
function leavesOf(root: Json, jsonOutput: boolean, flavor: Flavor): { leaves: Leaf[]; tags: Set<string> } {
  const type = isObject(root) && typeof root.type === 'string' ? root.type : '';
  const argumentsEvent = type.includes('arguments');
  const reasoningEvent = /reasoning|thinking/.test(type);
  const leaves: Leaf[] = [];
  const eventTags = new Set<string>();
  const walk = (node: Json, path: Segment[], key: string[], shape: string[], inDelta: boolean): void => {
    if (typeof node === 'string') {
      const field = String(path[path.length - 1] ?? '');
      const gemini = isGeminiText(path);
      const ollama = flavor === 'ndjson' && isOllamaText(path);
      const streamed = inDelta || field === 'delta' || gemini || ollama;
      if (!streamed) {
        leaves.push({ path, value: node });
        return;
      }
      const thinking = reasoningEvent || field === 'thinking' || (gemini && isThought(root, path));
      const json = JSON_FIELDS.has(field) || (field === 'delta' && argumentsEvent)
        || (jsonOutput && (ANSWER_FIELDS.has(field) || ollama) && !thinking);
      const tags = key.filter((segment) => segment.startsWith('#'));
      // A thought part and an answer part are two streams, even at one position.
      const suffix = gemini && isThought(root, path) ? '/#thought' : '';
      leaves.push({
        path,
        value: node,
        stream: {
          key: `${type}|${key.join('/')}${suffix}`,
          shape: `${type}|${shape.join('/')}${suffix}`,
          json,
          tags,
          final: endsStream(root, path),
        },
      });
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, position) => {
        const identified = isObject(item) && IDENTITY_FIELDS.some((field) => item[field] !== undefined);
        walk(item, [...path, position], [...key, identified ? '[]' : `[${position}]`], [...shape, '[]'], inDelta);
      });
      return;
    }
    if (!isObject(node)) return;
    const tags = IDENTITY_FIELDS.flatMap((field) => (node[field] !== undefined ? [`#${field}=${JSON.stringify(node[field])}`] : []));
    for (const tag of tags) eventTags.add(tag);
    for (const [name, child] of Object.entries(node)) {
      walk(child, [...path, name], [...key, ...tags, name], [...shape, name], inDelta || name === 'delta');
    }
  };
  walk(root, [], [], [], false);
  return { leaves, tags: eventTags };
}

/** A Gemini part marked `thought: true` is reasoning, not the answer. */
function isThought(root: Json, path: Segment[]): boolean {
  let node: Json | undefined = root;
  for (const segment of path.slice(0, -1)) {
    node = node !== null && typeof node === 'object' ? (node as Record<string | number, Json>)[segment] : undefined;
  }
  return isObject(node ?? null) && (node as { [key: string]: Json }).thought === true;
}

const setAt = (root: Json, path: Segment[], value: string): void => {
  let node = root as { [key: string]: Json } | Json[];
  for (const segment of path.slice(0, -1)) node = (node as Record<string | number, Json>)[segment] as typeof node;
  (node as Record<string | number, Json>)[path[path.length - 1]!] = value;
};

/**
 * The smallest event that carries `tail` for one streamed field: the scalar
 * fields along the way (ids, indexes, `type`), and inside `delta` only the
 * indexes and types that say where the text belongs.
 */
function closingEvent(root: Json, path: Segment[], tail: string): Json {
  const build = (node: Json, depth: number, inDelta: boolean): Json => {
    if (depth === path.length) return tail;
    const segment = path[depth]!;
    const childInDelta = inDelta || segment === 'delta';
    if (Array.isArray(node)) return [build(node[segment as number] ?? null, depth + 1, childInDelta)];
    if (!isObject(node)) return node;
    const out: { [key: string]: Json } = {};
    for (const [name, value] of Object.entries(node)) {
      if (name === segment) continue;
      const keep = inDelta ? name === 'type' || (IDENTITY_FIELDS as readonly string[]).includes(name) : value === null || typeof value !== 'object';
      if (keep) out[name] = value;
    }
    out[segment] = build(node[segment] ?? null, depth + 1, childInDelta);
    return out;
  };
  return build(root, 0, false);
}

interface ParsedEvent {
  /** Non-data lines (event, id, retry, comments), in order. */
  fieldLines: string[];
  data: string | undefined;
  eol: string;
}

type Flavor = 'sse' | 'ndjson';

/** How one wire format splits a stream into events and writes an event back. */
interface Framing {
  flavor: Flavor;
  /** The index just past the first complete event in `buffer`, or -1. */
  next(buffer: string): number;
  parse(raw: string): ParsedEvent;
  write(fieldLines: string[], data: string, eol: string): string;
}

function parseSseEvent(raw: string): ParsedEvent {
  const eol = /\r\n/.test(raw) ? '\r\n' : /\r/.test(raw) ? '\r' : '\n';
  const fieldLines: string[] = [];
  const data: string[] = [];
  for (const line of raw.split(LINE_BREAK)) {
    if (line === '') continue;
    if (line === 'data' || line.startsWith('data:')) {
      const value = line.slice(5);
      data.push(value.startsWith(' ') ? value.slice(1) : value);
    } else {
      fieldLines.push(line);
    }
  }
  return { fieldLines, data: data.length ? data.join('\n') : undefined, eol };
}

const SSE: Framing = {
  flavor: 'sse',
  next(buffer) {
    const match = EVENT_END.exec(buffer);
    return match ? match.index + match[0].length : -1;
  },
  parse: parseSseEvent,
  write: (fieldLines, data, eol) =>
    [...fieldLines, ...data.split('\n').map((line) => `data: ${line}`)].join(eol) + eol + eol,
};

const NDJSON: Framing = {
  flavor: 'ndjson',
  next(buffer) {
    const end = buffer.indexOf('\n');
    return end < 0 ? -1 : end + 1;
  },
  parse(raw) {
    const eol = raw.endsWith('\r\n') ? '\r\n' : raw.endsWith('\n') ? '\n' : '';
    const line = raw.slice(0, raw.length - eol.length);
    return { fieldLines: [], data: line.trim() ? line : undefined, eol };
  },
  write: (_fieldLines, data, eol) => data + eol,
};

/**
 * Restore placeholders in an SSE stream of JSON events. Each streamed field
 * (`delta.content`, a tool call's `arguments`, `partial_json`, Gemini's
 * `parts[].text`, ...) gets its own restorer, so a placeholder split across
 * events is rebuilt, and a field whose text is JSON gets the original escaped
 * for that JSON before the event itself is serialised.
 */
export function sseRestorer(vault: Vault, options: SseRestoreOptions = {}): SseRestorer {
  return eventRestorer(vault, options, SSE);
}

/**
 * The same for a newline-delimited JSON stream (`application/x-ndjson`, as
 * Ollama's native API sends): one JSON object per line, with the answer in
 * `message.content` or `response`.
 */
export function ndjsonRestorer(vault: Vault, options: SseRestoreOptions = {}): SseRestorer {
  return eventRestorer(vault, options, NDJSON);
}

function eventRestorer(vault: Vault, options: SseRestoreOptions, framing: Framing): SseRestorer {
  const entries = vault.entries();
  const escaped = escapeEntriesForJson(entries);
  const restoreWhole = buildJsonAwareRestore(entries);
  const restorePlain = buildRestore(entries);
  const restoreEscaped = buildRestore(escaped);
  const jsonOutput = options.jsonOutput === true;
  const maxEventChars = options.maxEventChars ?? Number.POSITIVE_INFINITY;
  const pending = new Map<string, Pending>();
  let buffer = '';
  // The last event ended in a CR at the end of a chunk, so an LF that starts
  // the next chunk completes that CRLF: it is not a line of its own. Passed on
  // when the event went out as it came, dropped when it was rewritten.
  let strayLf: 'keep' | 'drop' | undefined;

  // Emit what a field still holds back, as its own event, before the stream
  // moves past that field.
  const close = (keep: (key: string, entry: Pending) => boolean): string => {
    let out = '';
    for (const [key, entry] of [...pending]) {
      if (keep(key, entry)) continue;
      pending.delete(key);
      const tail = entry.restorer.flush();
      if (tail) out += framing.write(entry.fieldLines, JSON.stringify(closingEvent(entry.root, entry.path, tail)), entry.eol || '\n');
    }
    return out;
  };

  const handle = (raw: string): string => {
    const event = framing.parse(raw);
    if (event.data === undefined) return raw;
    let original: Json;
    try {
      // Nesting too deep to walk is restored as text, escaped for JSON.
      if (jsonDepthExceeds(event.data)) {
        const restored = restoreEscaped(event.data);
        return close(() => false) + (restored === event.data ? raw : framing.write(event.fieldLines, restored, event.eol));
      }
      original = JSON.parse(event.data) as Json;
    } catch {
      // Not JSON ([DONE], plain text): every streamed field is over.
      const restored = restorePlain(event.data);
      return close(() => false) + (restored === event.data ? raw : framing.write(event.fieldLines, restored, event.eol));
    }

    const { leaves, tags } = leavesOf(original, jsonOutput, framing.flavor);
    const streamed = leaves.flatMap((leaf) => (leaf.stream ? [leaf.stream] : []));
    const keys = new Set(streamed.map((field) => field.key));
    const shapes = new Set(streamed.map((field) => field.shape));
    // A field this event does not continue is finished, unless the event
    // continues a sibling of the same shape (the next tool call, another
    // choice). An event with no streamed text (a ping, usage, a block stop)
    // leaves the open fields alone, except the ones it names by identity:
    // `content_block_stop` with index 0 ends the fields of block 0.
    const before = streamed.length
      ? close((key, entry) => keys.has(key) || shapes.has(entry.shape))
      : close((_key, entry) => !entry.tags.length || !entry.tags.every((tag) => tags.has(tag)));

    let restored: Json | undefined;
    for (const leaf of leaves) {
      let value: string;
      if (leaf.stream) {
        let entry = pending.get(leaf.stream.key);
        if (!entry) {
          entry = {
            restorer: buildStreamRestore(leaf.stream.json ? escaped : entries),
            shape: leaf.stream.shape,
            tags: leaf.stream.tags,
            root: original,
            path: leaf.path,
            fieldLines: event.fieldLines,
            eol: event.eol,
          };
          pending.set(leaf.stream.key, entry);
        }
        Object.assign(entry, { root: original, path: leaf.path, fieldLines: event.fieldLines, eol: event.eol || entry.eol });
        value = entry.restorer.push(leaf.value);
        // The last event of a stream carries what the field still held.
        if (leaf.stream.final) {
          value += entry.restorer.flush();
          pending.delete(leaf.stream.key);
        }
      } else {
        value = restoreWhole(leaf.value);
      }
      if (value === leaf.value) continue;
      // `original` stays as the template for closing events; edit a copy.
      restored ??= JSON.parse(event.data) as Json;
      setAt(restored, leaf.path, value);
    }
    return before + (restored === undefined ? raw : framing.write(event.fieldLines, JSON.stringify(restored), event.eol));
  };

  return {
    push(chunk: string): string {
      buffer += chunk;
      let out = '';
      if (strayLf && buffer) {
        if (buffer.startsWith('\n')) {
          if (strayLf === 'keep') out += '\n';
          buffer = buffer.slice(1);
        }
        strayLf = undefined;
      }
      for (let end = framing.next(buffer); end >= 0; end = framing.next(buffer)) {
        const raw = buffer.slice(0, end);
        const written = handle(raw);
        out += written;
        buffer = buffer.slice(end);
        if (!buffer && raw.endsWith('\r')) strayLf = written.endsWith(raw) ? 'keep' : 'drop';
      }
      if (buffer.length > maxEventChars) {
        throw new SseEventTooLargeError(maxEventChars, out);
      }
      return out;
    },
    flush(): string {
      // An unterminated last event is still an event.
      const rest = buffer;
      buffer = '';
      return (rest.trim() ? handle(rest) : rest) + close(() => false);
    },
  };
}
