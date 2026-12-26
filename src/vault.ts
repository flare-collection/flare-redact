import {
  resolveDetectors,
  keyMatcher,
  allowMatcher,
  scanString,
  RedactionLimitError,
  type RedactOptions,
} from './engine.js';
import { mapGraph, PathHit } from './graph.js';
import { applyPaths, compilePaths, REMOVE } from './paths.js';
import { bytesToHex, hmacSha256Bytes } from './crypto.js';

export interface Vault {
  redact<T>(input: T): T;
  restore<T>(input: T): T;
  entries(): Array<[string, string]>;
  readonly size: number;
}

export interface VaultOptions extends RedactOptions {
  placeholder?: (detectorId: string, index: number) => string;
  /** Human-readable counters are predictable; use only for trusted local flows. */
  placeholderStyle?: 'opaque' | 'readable';
  /**
   * A secret that makes opaque placeholders deterministic: every vault with the
   * same key gives a value the same placeholder (an HMAC of the detector and
   * the value), so a conversation sent again turn after turn keeps the same
   * text and the model sees the same token for the same value. Each vault
   * still only restores the values it redacted itself. Without a key the
   * tokens are random. Ignored when `placeholder` is set or the style is
   * `readable`.
   */
  placeholderKey?: string | Uint8Array;
  /**
   * For `wrapOpenAI`, `wrapAnthropic` and `flareRedactMiddleware`, which make
   * a vault per call: with `true` (the default) they draw one random
   * `placeholderKey` when they are set up, so a conversation resent on every
   * call keeps its placeholders and the provider's prompt cache. `false`
   * gives fresh random placeholders on every call. `createVault` itself
   * ignores it.
   */
  stablePlaceholders?: boolean;
  /**
   * The most distinct values the vault may hold. A `redact()` call that would
   * pass it throws a `RedactionLimitError` and adds nothing: the values it had
   * already stored in that call are taken out again. Default: no limit.
   */
  maxEntries?: number;
}

/** A vault's `redact()` refused because it would pass `maxEntries`. */
export class VaultFullError extends RedactionLimitError {
  constructor(readonly maxEntries: number) {
    super(`The vault already holds ${maxEntries} values, its configured limit.`);
    this.name = 'VaultFullError';
  }
}

/**
 * The options a wrapper that makes one vault per call should use: unless the
 * caller chose their own placeholders or turned this off, every vault gets the
 * same random key, drawn here once.
 */
export function perCallVaultOptions(opts: VaultOptions): VaultOptions {
  if (opts.placeholderKey !== undefined || opts.placeholder || opts.placeholderStyle === 'readable' || opts.stablePlaceholders === false) {
    return opts;
  }
  const provider = globalThis.crypto;
  if (!provider?.getRandomValues) throw new Error('Web Crypto is required to create opaque vault placeholders.');
  return { ...opts, placeholderKey: provider.getRandomValues(new Uint8Array(32)) };
}

function opaqueToken(): string {
  const provider = globalThis.crypto;
  if (!provider?.getRandomValues) throw new Error('Web Crypto is required to create opaque vault placeholders.');
  const bytes = provider.getRandomValues(new Uint8Array(12));
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

/** The same 24 hex digits as opaqueToken, taken from an HMAC instead of chance. */
function keyedToken(key: string | Uint8Array, detectorId: string, value: string): string {
  return bytesToHex(hmacSha256Bytes(key, `${detectorId}\u0000${value}`).subarray(0, 12));
}

/**
 * Placeholders sorted by UTF-16 code units, so the ones that share a prefix
 * sit next to each other and a binary search on the next character narrows
 * the range: a trie without the nodes. Finding the placeholder that starts at
 * a position costs a few comparisons per character of it, however many
 * entries the vault holds, and works for every placeholder format (opaque,
 * readable or the caller's own), unlike one regex alternation of all of them,
 * which V8 compiles in superlinear time and which froze the event loop for
 * seconds with a few thousand entries.
 */
interface PlaceholderIndex {
  readonly keys: string[];
  readonly values: string[];
  readonly maxLength: number;
  /** The first code units of all placeholders, to skip text quickly. */
  readonly first: Set<number>;
}

function indexPlaceholders(entries: Array<[string, string]>): PlaceholderIndex {
  // The last entry for a placeholder wins, as with `new Map(entries)`. An
  // empty placeholder would match between every pair of characters; skip it.
  const lookup = new Map<string, string>();
  for (const [placeholder, original] of entries) if (placeholder) lookup.set(placeholder, original);
  const keys = [...lookup.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const first = new Set<number>();
  let maxLength = 0;
  for (const key of keys) {
    first.add(key.charCodeAt(0));
    if (key.length > maxLength) maxLength = key.length;
  }
  return { keys, values: keys.map((key) => lookup.get(key)!), maxLength, first };
}

/** The first index in [lo, hi) whose key has a code unit >= `unit` at `depth`. */
function lowerBound(keys: string[], lo: number, hi: number, depth: number, unit: number): number {
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (keys[mid]!.charCodeAt(depth) < unit) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Walk `text` from `at` through the sorted keys. Returns the index of the
 * longest key that starts at `at` (or -1), and whether the walk reached the end
 * of `text` with a longer key still possible.
 */
function walkKeys(index: PlaceholderIndex, text: string, at: number): { hit: number; open: boolean } {
  const { keys } = index;
  let lo = 0;
  let hi = keys.length;
  let hit = -1;
  for (let depth = 0; at + depth < text.length; depth++) {
    // Every key in [lo, hi) is longer than `depth` and shares the text so far,
    // so the range is sorted by the code unit at `depth`.
    const unit = text.charCodeAt(at + depth);
    lo = lowerBound(keys, lo, hi, depth, unit);
    hi = lowerBound(keys, lo, hi, depth, unit + 1);
    if (lo >= hi) return { hit, open: false };
    // A key that ends here sorts before the longer keys it is a prefix of.
    if (keys[lo]!.length === depth + 1) {
      hit = lo;
      lo++;
      if (lo >= hi) return { hit, open: false };
    }
  }
  return { hit, open: lo < hi };
}

/**
 * Build a single-pass restorer from placeholder→original entries. At each
 * position the longest placeholder that starts there wins, so prefix-like
 * custom tokens cannot clobber peers; text after a match is scanned from its
 * end, and an original put back is never scanned again.
 */
export function buildRestore(entries: Array<[string, string]>): (text: string) => string {
  const index = indexPlaceholders(entries);
  if (!index.keys.length) return (t) => t;
  const { keys, values, first } = index;
  const only = first.size === 1 ? String.fromCharCode(first.values().next().value!) : undefined;
  return (text) => {
    let out = '';
    let cursor = 0;
    let i = 0;
    while (i < text.length) {
      if (only !== undefined) {
        i = text.indexOf(only, i);
        if (i < 0) break;
      } else if (!first.has(text.charCodeAt(i))) {
        i++;
        continue;
      }
      const { hit } = walkKeys(index, text, i);
      if (hit < 0) {
        i++;
        continue;
      }
      out += text.slice(cursor, i) + values[hit]!;
      i += keys[hit]!.length;
      cursor = i;
    }
    return cursor === 0 ? text : out + text.slice(cursor);
  };
}

const LETTERS_ONLY = /^[\p{L}\p{M}]+$/u;

/**
 * An ASCII letter, a digit or `_`. Other letters do not count: Chinese,
 * Japanese, Korean and Thai text puts a value right next to its own words.
 */
function wordAt(text: string, at: number): boolean {
  const code = text.charCodeAt(at);
  return (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || code === 95;
}

/** Whether a backslash at `at` starts an escape: an even number of backslashes stand before it. */
function startsEscape(text: string, at: number): boolean {
  if (text[at] !== '\\') return false;
  let first = at;
  while (first > 0 && text[first - 1] === '\\') first--;
  return (at - first) % 2 === 0;
}

/** Whether the text before `at` ends in a JSON escape such as `\n` or `\u0020`. */
const afterEscape = (text: string, at: number): boolean =>
  (at > 1 && 'bfnrt'.includes(text[at - 1]!) && startsEscape(text, at - 2))
  || (at > 5 && text[at - 5] === 'u' && hex4(text, at - 4) >= 0 && startsEscape(text, at - 6));

/**
 * Whether a stored original is looked for in other text (FRS-1 §11). Short
 * values, and short plain words such as `secret`, turn up in ordinary text; the
 * upper limit bounds the work a hostile value can cause.
 */
function isSearchable(original: string): boolean {
  if (original.length < 6) return false;
  const length = [...original].length;
  return length <= 8192 && (length >= 8 || (length >= 6 && !LETTERS_ONLY.test(original)));
}

/** A string to look for: a stored original, or a placeholder, which stays as it is. */
interface Known {
  text: string;
  placeholder: string;
  original: boolean;
  /** Whether the original starts and ends with a word character. */
  wordStart: boolean;
  wordEnd: boolean;
  /** How many strings lead up to this one through `prefix`, itself included. */
  depth: number;
  /** The longest other string that this one starts with. */
  prefix?: Known;
  /** A string further up the same line, so a search along it takes logarithmic time. */
  jump?: Known;
  /** The longest one up the line that does not end inside a word of this one. */
  open?: Known;
  /** The longest one up the line that is a placeholder. */
  token?: Known;
}

const HEAD = 6;

/** How many keys sort before `text` or equal it. */
function countUpTo(keys: Known[], text: string): number {
  let lo = 0;
  let hi = keys.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (keys[mid]!.text <= text) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Where the keys that start with the one at `at` end: they stand right after it. */
function endOfStart(keys: Known[], at: number): number {
  const { text } = keys[at]!;
  let lo = at + 1;
  let hi = keys.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (keys[mid]!.text.slice(0, text.length) === text) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** How many characters two strings have in common at the start; slices compare much faster than characters. */
function commonStart(a: string, b: string): number {
  let lo = 0;
  let hi = Math.min(a.length, b.length);
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1;
    if (a.slice(lo, mid) === b.slice(lo, mid)) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** The longest key that `text` starts with, given the last key that does not sort after `text`. */
function longestStart(last: Known | undefined, text: string): Known | undefined {
  if (!last || text.slice(0, last.text.length) === last.text) return last;
  if (!last.prefix) return undefined;
  const common = commonStart(last.text, text);
  let known: Known | undefined = last;
  while (known && known.text.length > common) {
    known = known.jump && known.jump.text.length > common ? known.jump : known.prefix;
  }
  return known;
}

/** Set what follows from `prefix`. The links of the prefix itself must be set already. */
function link(known: Known, prefix: Known | undefined): void {
  known.prefix = prefix;
  if (!prefix) {
    known.depth = 1;
    known.jump = known.open = known.token = undefined;
    return;
  }
  const near = prefix.jump?.depth ?? 0;
  known.depth = prefix.depth + 1;
  known.jump = prefix.depth - near === near - (prefix.jump?.jump?.depth ?? 0) ? prefix.jump?.jump : prefix;
  known.open = prefix.original && prefix.wordEnd && wordAt(known.text, prefix.text.length) ? prefix.open : prefix;
  known.token = prefix.original ? prefix.token : prefix;
}

/**
 * Finds stored originals in text and replaces them with their placeholders.
 * Placeholders already in the text are stepped over whole, so text inside one
 * is never rewritten.
 *
 * Strings with the same first characters are kept in one sorted list. At a
 * position, every string that matches there is the last one that does not sort
 * after the rest of the text, or up its line of prefixes, so the cost hardly
 * grows with the number of stored values, whatever they look like. A new value
 * is added without a rebuild.
 */
class KnownValues {
  private readonly groups = new Map<string, { keys: Known[]; longest: number }>();
  /** The first code units of everything filed, to skip text quickly. */
  private readonly first = new Set<number>();
  /** The lengths under HEAD that placeholders have; originals are longer. */
  private readonly short = new Set<number>();
  private size = 0;
  private originals = 0;
  /** The last run of backslashes seen, so a long one is not counted again at every position. */
  private runStart = -1;
  private runEnd = -1;
  /** How far the quotes of a JSON document were counted, and whether a string is open there. */
  private quotesTo = 0;
  private quoted = false;

  /** With `json`, for text that is a JSON document: originals are looked for as they are written there. */
  constructor(private readonly json: boolean) {}

  /** Take in the entries stored since the last call. */
  update(entries: Map<string, string>): this {
    if (this.size === entries.size) return this;
    const added: Known[] = [];
    let i = 0;
    for (const [placeholder, original] of entries) {
      if (i++ < this.size) continue;
      if (placeholder) added.push({ text: placeholder, placeholder, original: false, wordStart: false, wordEnd: false, depth: 1 });
      if (!isSearchable(original)) continue;
      this.originals++;
      added.push({
        text: this.json ? JSON.stringify(original).slice(1, -1) : original,
        placeholder,
        original: true,
        wordStart: wordAt(original, 0),
        wordEnd: wordAt(original, original.length - 1),
        depth: 1,
      });
    }
    this.size = entries.size;
    added.sort((a, b) => (a.text < b.text ? -1 : a.text > b.text ? 1 : 0));
    for (let from = 0; from < added.length; ) {
      const head = added[from]!.text.slice(0, HEAD);
      let to = from + 1;
      while (to < added.length && added[to]!.text.slice(0, HEAD) === head) to++;
      this.add(head, added.slice(from, to));
      from = to;
    }
    return this;
  }

  /** File sorted strings that share a head, then link them and the longer keys that start with one of them. */
  private add(head: string, added: Known[]): void {
    let group = this.groups.get(head);
    if (!group) this.groups.set(head, (group = { keys: [], longest: 0 }));
    const { keys } = group;
    const fresh: number[] = [];
    for (const known of added) {
      const { text } = known;
      const at = countUpTo(keys, text);
      const before = keys[at - 1];
      if (before?.text !== text) {
        keys.splice(at, 0, known);
        fresh.push(at);
      } else if (!known.original && before.original) {
        // An original that reads like a placeholder: the placeholder stays.
        before.original = false;
        if (fresh.at(-1) !== at - 1) fresh.push(at - 1);
      }
      group.longest = Math.max(group.longest, text.length);
      this.first.add(text.charCodeAt(0));
      if (text.length < HEAD) this.short.add(text.length);
    }

    let done = 0;
    for (let f = 0; f < fresh.length; f++) {
      if (fresh[f]! < done) continue;
      // The new keys that the current one starts with, each with the end of its range.
      const around: Array<{ known: Known; end: number }> = [];
      let next = f;
      done = endOfStart(keys, fresh[f]!);
      for (let at = fresh[f]!; at < done; at++) {
        const known = keys[at]!;
        while (around.length && around.at(-1)!.end <= at) around.pop();
        if (fresh[next] === at) {
          next++;
          link(known, longestStart(keys[at - 1], known.text));
          around.push({ known, end: endOfStart(keys, at) });
          continue;
        }
        const nearest = around.at(-1)!.known;
        link(known, known.prefix && known.prefix.text.length > nearest.text.length ? known.prefix : nearest);
      }
    }
  }

  /** The longest known string that stands at `at`. */
  private at(text: string, at: number): Known | undefined {
    const hit = this.inGroup(text, at, text.slice(at, at + HEAD));
    if (hit || !this.short.size) return hit;
    for (let length = HEAD - 1; length > 0; length--) {
      const short = this.short.has(length) && this.inGroup(text, at, text.slice(at, at + length));
      if (short) return short;
    }
    return undefined;
  }

  /**
   * An original must not be cut out of a longer word or number, nor start
   * inside an escape, nor stand outside the strings of a JSON document, where
   * only a number could be. All originals that match at one position begin with
   * the same character, so when one cannot start there, none can.
   */
  private inGroup(text: string, at: number, head: string): Known | undefined {
    const group = this.groups.get(head);
    if (!group) return undefined;
    const rest = text.slice(at, at + group.longest);
    const known = longestStart(group.keys[countUpTo(group.keys, rest) - 1], rest);
    if (!known?.original) return known;
    if ((this.json && (this.inEscape(text, at) || !this.inString(text, at))) || (known.wordStart && wordAt(text, at - 1) && !afterEscape(text, at))) {
      return known.token;
    }
    return known.wordEnd && wordAt(text, at + known.text.length) ? known.open : known;
  }

  /** Whether the character at `at` comes right after a backslash that starts an escape. */
  private inEscape(text: string, at: number): boolean {
    let start = at;
    while (start > 0 && text[start - 1] === '\\') {
      start--;
      if (start === this.runEnd) {
        start = this.runStart;
        break;
      }
    }
    if (start === at) return false;
    this.runStart = start;
    this.runEnd = at - 1;
    return (at - start) % 2 === 1;
  }

  /** Whether the character at `at` is inside a string of the JSON document. Asked from left to right. */
  private inString(text: string, at: number): boolean {
    let i = this.quotesTo;
    for (; i < at; i++) {
      const code = text.charCodeAt(i);
      if (code === 92) i++;
      else if (code === 34) this.quoted = !this.quoted;
    }
    this.quotesTo = i;
    return this.quoted;
  }

  hide(text: string): string {
    if (!this.originals) return text;
    this.runStart = this.runEnd = -1;
    this.quotesTo = 0;
    this.quoted = false;
    let out = '';
    let cursor = 0;
    let i = 0;
    while (i < text.length) {
      const known = this.first.has(text.charCodeAt(i)) ? this.at(text, i) : undefined;
      if (!known) {
        i++;
        continue;
      }
      if (known.original) {
        out += text.slice(cursor, i) + known.placeholder;
        cursor = i + known.text.length;
      }
      i += known.text.length;
    }
    return cursor === 0 ? text : out + text.slice(cursor);
  }
}

/**
 * Each original escaped for the inside of a JSON string literal:
 * `JSON.stringify(value).slice(1, -1)`. A placeholder can only sit inside a
 * string in valid JSON, so an original spliced in this form keeps the JSON
 * valid, and quotes, backslashes or control characters in it cannot end the
 * string and add or replace fields.
 */
export function escapeEntriesForJson(entries: Array<[string, string]>): Array<[string, string]> {
  return entries.map(([placeholder, original]) => [placeholder, JSON.stringify(original).slice(1, -1)]);
}

const SIMPLE_ESCAPES: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

function hex4(text: string, at: number): number {
  const digits = text.slice(at, at + 4);
  return /^[0-9A-Fa-f]{4}$/.test(digits) ? parseInt(digits, 16) : -1;
}

/**
 * `text` read as the content of a JSON string literal, or `undefined` when it
 * is not valid content: an unescaped quote or control character, an unknown or
 * cut-off escape, or a `\u` escape that leaves a lone surrogate (FRS-1 §11).
 */
export function decodeJsonStringContent(text: string): string | undefined {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const code = text.charCodeAt(i);
    if (code === 0x22 || code < 0x20) return undefined;
    if (code !== 0x5c) {
      out += text[i++];
      continue;
    }
    const simple = SIMPLE_ESCAPES[text[i + 1] ?? ''];
    if (simple !== undefined) {
      out += simple;
      i += 2;
      continue;
    }
    if (text[i + 1] !== 'u') return undefined;
    const unit = hex4(text, i + 2);
    i += 6;
    if (unit < 0 || (unit >= 0xdc00 && unit <= 0xdfff)) return undefined;
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const low = text[i] === '\\' && text[i + 1] === 'u' ? hex4(text, i + 2) : -1;
      if (low < 0xdc00 || low > 0xdfff) return undefined;
      out += String.fromCharCode(unit, low);
      i += 6;
      continue;
    }
    out += String.fromCharCode(unit);
  }
  return out;
}

/** True when `text` is a complete JSON object or array. */
export function isJsonDocument(text: string): boolean {
  const first = text.trimStart()[0];
  if (first !== '{' && first !== '[') return false;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * `buildRestore`, except that a string which is a JSON object or array (tool
 * call arguments, JSON-mode output) gets its originals JSON-escaped, so it is
 * still valid JSON with the same structure after the restore.
 */
export function buildJsonAwareRestore(entries: Array<[string, string]>): (text: string) => string {
  if (!entries.length) return (t) => t;
  const plain = buildRestore(entries);
  let escaped: ((text: string) => string) | undefined;
  return (text) => {
    const restored = plain(text);
    if (restored === text || !isJsonDocument(text)) return restored;
    escaped ??= buildRestore(escapeEntriesForJson(entries));
    return escaped(text);
  };
}

const formatType = (value: unknown): unknown => (value && typeof value === 'object' ? (value as { type?: unknown }).type : undefined);

/**
 * Whether a request body asks for JSON output, so the streamed answer is JSON:
 * OpenAI `response_format` (Chat Completions) or `text.format` (Responses),
 * Anthropic `output_config.format` or the beta `output_format`.
 */
export function requestsJsonOutput(body: unknown): boolean {
  if (!body || typeof body !== 'object') return false;
  const request = body as Record<string, unknown>;
  const openai = [formatType(request.response_format), formatType((request.text as { format?: unknown } | undefined)?.format)];
  const anthropic = [formatType((request.output_config as { format?: unknown } | undefined)?.format), formatType(request.output_format)];
  return openai.some((type) => type === 'json_object' || type === 'json_schema') || anthropic.includes('json_schema');
}

export interface IncrementalRestorer {
  push(chunk: string): string;
  flush(): string;
}

/**
 * Restore placeholders across arbitrary stream chunk boundaries. This uses the
 * actual placeholder strings, so custom formats do not need square brackets.
 */
export function buildStreamRestore(entries: Array<[string, string]>): IncrementalRestorer {
  const restoreText = buildRestore(entries);
  const index = indexPlaceholders(entries);
  let buffer = '';

  // The longest end of the buffer that is the start of a placeholder, but not
  // a whole one (unless a longer placeholder also starts with it): those
  // characters wait for the next chunk.
  const pendingPrefixLength = (): number => {
    if (!index.keys.length) return 0;
    const limit = Math.min(buffer.length, index.maxLength - 1);
    for (let start = buffer.length - limit; start < buffer.length; start++) {
      if (index.first.has(buffer.charCodeAt(start)) && walkKeys(index, buffer, start).open) return buffer.length - start;
    }
    return 0;
  };

  return {
    push(chunk: string): string {
      buffer += chunk;
      const keep = pendingPrefixLength();
      const emitEnd = buffer.length - keep;
      const emit = buffer.slice(0, emitEnd);
      buffer = buffer.slice(emitEnd);
      return restoreText(emit);
    },
    flush(): string {
      const out = restoreText(buffer);
      buffer = '';
      return out;
    },
  };
}

function walkStrings(value: unknown, fn: (s: string) => string): unknown {
  return mapGraph(value, fn);
}

function redactGraph(
  value: unknown,
  redactString: (text: string) => string,
  matchKey: (key: string) => boolean,
  allow: (value: string) => boolean,
  mint: (value: string, detectorId: string) => string,
): unknown {
  return mapGraph(value, redactString, {
    matches: matchKey,
    replace: (text) => (allow(text) ? undefined : mint(text, 'sensitive_key')),
  });
}

/**
 * Members in which the APIs of model providers read a fixed word. A password
 * that is such a word (`assistant`, `required`) must not replace it, or the
 * provider rejects the request (FRS-1 §11).
 */
const FIXED_WORDS = new Set(['role', 'type', 'status', 'tool_choice', 'truncation']);

const HIDE_KNOWN = new WeakMap<Vault, <T>(input: T) => T>();

/**
 * The second half of `redact()` on its own: replaces the values the vault
 * already holds and looks for nothing new. A caller that redacts one request
 * in several calls runs it over the result, so a value found in a later part is
 * hidden in the earlier ones too.
 */
export function hideKnown<T>(vault: Vault, input: T): T {
  return HIDE_KNOWN.get(vault)?.(input) ?? input;
}

/**
 * A reversible redactor. `redact()` swaps each secret for a stable opaque
 * placeholder and remembers the mapping; `restore()` puts the originals back.
 * The same value always gets the same placeholder, so references survive a
 * round trip: send the redacted text to an LLM, then restore its answer.
 *
 * A value the vault holds is also hidden where no detector would recognise it:
 * after `password: hunter2xyz`, a later `I set it to hunter2xyz` is covered as
 * well. That takes an exact match of 8 characters or more, or of 6 or 7 that are
 * not all letters. Numbers and member names stay as they are.
 */
export function createVault(opts: VaultOptions = {}): Vault {
  const dets = resolveDetectors(opts);
  const allow = allowMatcher(opts);
  const matchKey = keyMatcher(opts);
  const paths = compilePaths(opts.paths);
  const key = opts.placeholderKey;
  if (key !== undefined && !(typeof key === 'string' ? key.length : key instanceof Uint8Array && key.length)) {
    throw new TypeError('placeholderKey must be a non-empty string or Uint8Array.');
  }
  const own = opts.placeholder;
  const fmt: (detectorId: string, index: number, value: string) => string = own ? (id, n) => own(id, n) : (opts.placeholderStyle === 'readable'
    ? ((id, n) => `[${id.toUpperCase()}_${n}]`)
    : key !== undefined
      ? ((id, _n, value) => `[FR_${id.toUpperCase()}_${keyedToken(key, id, value)}]`)
      : ((id) => `[FR_${id.toUpperCase()}_${opaqueToken()}]`));

  const maxEntries = opts.maxEntries ?? Number.POSITIVE_INFINITY;
  if (maxEntries !== Number.POSITIVE_INFINITY && !(Number.isSafeInteger(maxEntries) && maxEntries > 0)) {
    throw new RangeError('maxEntries must be a positive whole number.');
  }

  const origToPh = new Map<string, string>();
  const phToOrig = new Map<string, string>();
  const counts = new Map<string, number>();
  // What the current redact() call stored, so a failed call can take it out.
  let added: Array<[string, string]> = [];

  // How long the placeholders are, by the character they start with, and the
  // characters they end with: enough to skip nearly every other text.
  const lengths = new Map<number, Set<number>>();
  const ends = new Set<number>();
  /** The length of the longest placeholder that stands at `at`, or 0. */
  const placeholderAt = (text: string, at: number): number => {
    let hit = 0;
    for (const length of lengths.get(text.charCodeAt(at)) ?? []) {
      if (length > hit && ends.has(text.charCodeAt(at + length - 1)) && phToOrig.has(text.slice(at, at + length))) hit = length;
    }
    return hit;
  };

  // Text that went through this vault before can hold its placeholders. One
  // inside a new original would come back from a restore as it is, so they stay
  // in the text and only the pieces around them are stored, once all are found:
  // a piece may get a placeholder that the rest of the value reads like.
  const mint = (captured: string, detId: string): string => {
    const parts: string[] = [];
    let from = 0;
    for (let at = 0; at < captured.length; ) {
      const length = placeholderAt(captured, at);
      if (!length) {
        at++;
        continue;
      }
      parts.push(captured.slice(from, at), captured.slice(at, at + length));
      from = at += length;
    }
    if (!from) return store(captured, detId);
    parts.push(captured.slice(from));
    // Pieces and placeholders take turns.
    return parts.map((part, i) => (part && i % 2 === 0 ? store(part, detId) : part)).join('');
  };

  const store = (value: string, detId: string): string => {
    const existing = origToPh.get(value);
    if (existing) return existing;
    if (phToOrig.size >= maxEntries) {
      throw new VaultFullError(maxEntries);
    }
    const n = (counts.get(detId) ?? 0) + 1;
    counts.set(detId, n);
    const ph = fmt(detId, n, value);
    const collision = phToOrig.get(ph);
    if (collision !== undefined && collision !== value) {
      throw new Error(`Placeholder generator produced a duplicate token for ${detId}.`);
    }
    origToPh.set(value, ph);
    phToOrig.set(ph, value);
    added.push([value, detId]);
    if (ph) {
      const start = ph.charCodeAt(0);
      lengths.set(start, (lengths.get(start) ?? new Set()).add(ph.length));
      ends.add(ph.charCodeAt(ph.length - 1));
    }
    return ph;
  };

  // The stored values, ready to be found in text: as they are, and as JSON writes them.
  let known: { plain: KnownValues; json: KnownValues } | undefined;

  // A redact() call stores all of its values or none of them, so an input
  // that fails part way (a limit, a string too long) leaves the vault as it was.
  const atomically = <T>(run: () => T): T => {
    added = [];
    try {
      return run();
    } catch (error) {
      for (const [value, detId] of added) {
        const ph = origToPh.get(value)!;
        origToPh.delete(value);
        phToOrig.delete(ph);
        counts.set(detId, counts.get(detId)! - 1);
      }
      known = undefined;
      throw error;
    } finally {
      added = [];
    }
  };

  const redactStr = (text: string): string => {
    const hits = scanString(text, dets, allow, opts);
    if (!hits.length) return text;
    // A value captured from JSON text is stored decoded, so restoring it into
    // JSON escapes it exactly once and restoring it into prose gives the value.
    const json = isJsonDocument(text);
    let out = '';
    let cursor = 0;
    for (const h of hits) {
      out += text.slice(cursor, h.start);
      // Only the secret becomes a placeholder; a key name, scheme or quotes
      // around it stay, so `DB_PASSWORD=…` keeps its name and JSON stays JSON.
      const kept = h.det.keep?.(h.value);
      const [prefix, suffix] = kept ?? ['', ''];
      const value = kept ? h.value.slice(prefix.length, h.value.length - suffix.length) : h.value;
      out += prefix + mint(json ? (decodeJsonStringContent(value) ?? value) : value, h.det.id) + suffix;
      cursor = h.end!;
    }
    return out + text.slice(cursor);
  };

  // Path rules: a matched string becomes a placeholder that restores to it; in a
  // matched object every string inside does, so restoring gives the object back.
  const mintPath = (s: string): string => (allow(s) ? s : mint(s, 'sensitive_path'));
  const withPaths = (input: unknown): unknown => !paths ? input : applyPaths(input, paths, (value) => {
    if (opts.remove) return REMOVE;
    if (value === undefined || value === null) return value;
    if (typeof value === 'string') return new PathHit(mintPath(value));
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return new PathHit(mintPath(String(value)));
    }
    // Numbers and binary data inside the matched value are minted too.
    return new PathHit(mapGraph(value, mintPath, {
      matches: () => false,
      replace: (text) => (allow(text) ? undefined : mint(text, 'sensitive_path')),
    }, true));
  });

  const hideKnownIn = <T>(input: T): T => {
    if (!phToOrig.size) return input;
    const { plain, json } = (known ??= { plain: new KnownValues(false), json: new KnownValues(true) });
    return mapGraph(input, (text) => (isJsonDocument(text) ? json : plain).update(phToOrig).hide(text), {
      matches: () => false,
      replace: () => undefined,
      leaves: (key, text) => FIXED_WORDS.has(key) && origToPh.has(text),
    }) as T;
  };

  const vault: Vault = {
    redact: <T>(input: T) => atomically(() => hideKnownIn(redactGraph(withPaths(input), redactStr, matchKey, allow, mint) as T)),
    restore: <T>(input: T) => walkStrings(input, buildJsonAwareRestore([...phToOrig])) as T,
    entries: () => [...phToOrig],
    get size() {
      return phToOrig.size;
    },
  };
  HIDE_KNOWN.set(vault, hideKnownIn);
  return vault;
}

/**
 * Put originals back into any text/object using a vault or a placeholder→value
 * map. A string that is a JSON object or array gets the originals JSON-escaped.
 */
export function restore<T>(input: T, source: Vault | Map<string, string> | Record<string, string>): T {
  const entries: Array<[string, string]> =
    source instanceof Map
      ? [...source]
      : typeof (source as Vault).entries === 'function'
        ? (source as Vault).entries()
        : Object.entries(source as Record<string, string>);
  if (!entries.length) return input;
  return walkStrings(input, buildJsonAwareRestore(entries)) as T;
}
