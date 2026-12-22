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
 * A reversible redactor. `redact()` swaps each secret for a stable opaque
 * placeholder and remembers the mapping; `restore()` puts the originals back.
 * The same value always gets the same placeholder, so references survive a
 * round trip — send the redacted text to an LLM, then restore its answer.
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

  const mint = (value: string, detId: string): string => {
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
    return ph;
  };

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

  return {
    redact: <T>(input: T) => atomically(() => redactGraph(withPaths(input), redactStr, matchKey, allow, mint) as T),
    restore: <T>(input: T) => walkStrings(input, buildJsonAwareRestore([...phToOrig])) as T,
    entries: () => [...phToOrig],
    get size() {
      return phToOrig.size;
    },
  };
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
