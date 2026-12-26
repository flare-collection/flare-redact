import { RedactionLimitError } from './engine.js';

const INDEX = /^(?:0|[1-9][0-9]*)$/;

/**
 * How many objects deep a walk goes before it gives up with a
 * RedactionLimitError. Real data is a few dozen levels deep at most; past a
 * few hundred, the recursion would run out of call stack (around 900 levels of
 * plain objects with Node's default stack) and throw a bare RangeError.
 */
export const MAX_GRAPH_DEPTH = 500;

/** The error a walk throws past {@link MAX_GRAPH_DEPTH}. */
export const graphTooDeep = (): RedactionLimitError =>
  new RedactionLimitError(`Input is nested more than ${MAX_GRAPH_DEPTH} levels deep, the limit for redacting an object graph.`);

/** A native stack overflow: V8 and JavaScriptCore throw a RangeError, SpiderMonkey an InternalError. */
const isStackOverflow = (error: unknown): boolean =>
  error instanceof Error
  && ((error instanceof RangeError && /call stack/i.test(error.message)) || (error.name === 'InternalError' && /recursion/i.test(error.message)));

type StringMapper = (value: string) => string;

/**
 * The parts of an error chain that JavaScript keeps non-enumerable: `cause`
 * and AggregateError's `errors`. A logger prints them, so a walk that only
 * follows enumerable properties would drop the real reason for a failure.
 */
export function errorChain(error: Error): Array<[string, PropertyDescriptor]> {
  const out: Array<[string, PropertyDescriptor]> = [];
  for (const key of ['cause', 'errors']) {
    const descriptor = Object.getOwnPropertyDescriptor(error, key);
    if (descriptor && !descriptor.enumerable && 'value' in descriptor) out.push([key, descriptor]);
  }
  return out;
}
/**
 * How a walk treats values under a sensitive key (spec section 9). Everything
 * reachable from such a value is sensitive: strings, numbers and binary data
 * are replaced whole, at any depth, whatever the nested member names are.
 */
export interface SensitiveRule {
  /** Whether a member name (or a string Map key) is sensitive. */
  matches(key: string): boolean;
  /** The replacement for a sensitive value's text, or undefined when the allowlist keeps it. */
  replace(text: string): string | undefined;
  /** Whether the string `text` directly under the member `key` stays as it is. */
  leaves?(key: string, text: string): boolean;
}

const isLeft = (rule: SensitiveRule | undefined, key: unknown, value: unknown): boolean =>
  rule?.leaves !== undefined && typeof key === 'string' && typeof value === 'string' && rule.leaves(key, value);

/** The text a sensitive number stands for: ECMAScript Number::toString (or the bigint digits). */
export function numberText(value: number | bigint): string {
  return String(value);
}

/** The text a symbol or a function prints as: `Symbol(desc)`, or its source. */
export function printedText(value: symbol | Function): string {
  return typeof value === 'symbol' ? value.toString() : Function.prototype.toString.call(value);
}

/** The text sensitive binary data stands for: its bytes in lowercase hex. */
export function bytesText(value: ArrayBuffer | ArrayBufferView): string {
  const bytes = value instanceof ArrayBuffer
    ? new Uint8Array(value)
    : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

type Constructor = abstract new (...args: never[]) => object;

/** A global constructor, or undefined where the runtime has none. */
function globalClass(name: string): Constructor | undefined {
  const value = (globalThis as Record<string, unknown>)[name];
  return typeof value === 'function' ? (value as Constructor) : undefined;
}

/**
 * Built-ins whose state lives in internal slots: a copy made from their
 * prototype has none of it and throws when it is used or printed, and there is
 * no readable data in them to mask. A walk passes them through as they are.
 */
const OPAQUE: readonly Constructor[] = [
  'WeakRef', 'FinalizationRegistry', 'SharedArrayBuffer', 'Blob', 'ReadableStream', 'WritableStream',
  'TransformStream', 'AbortController', 'AbortSignal', 'MessagePort', 'MessageChannel', 'BroadcastChannel',
].map(globalClass).filter((ctor): ctor is Constructor => ctor !== undefined);

const HEADERS = globalClass('Headers');
const FORM_DATA = globalClass('FormData');
const SEARCH_PARAMS = globalClass('URLSearchParams');
const REQUEST = globalClass('Request');
const RESPONSE = globalClass('Response');

/** Values a walk returns as they are instead of copying. */
export function isAtomicObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  if (proto === Object.prototype || proto === Array.prototype || proto === null) return false;
  return value instanceof Date
    || value instanceof RegExp
    || value instanceof Promise
    || value instanceof WeakMap
    || value instanceof WeakSet
    || value instanceof ArrayBuffer
    || ArrayBuffer.isView(value)
    || OPAQUE.some((ctor) => value instanceof ctor);
}

/**
 * Headers, FormData, Request and Response keep their data in internal slots,
 * where a property walk cannot see it. This is that data as a plain object a
 * walk can read and mask: a Headers or FormData becomes name → value (or the
 * values of a repeated name), so `authorization` and `cookie` are masked by
 * name; a Request or Response becomes its method or status, url and headers.
 * Its body is a stream that cannot be read without consuming it, so it is left
 * out. Returns undefined for anything else.
 */
export function slotView(value: object): Record<string, unknown> | undefined {
  if (HEADERS && value instanceof HEADERS) return entriesView(value as unknown as Iterable<[string, unknown]>);
  if (FORM_DATA && value instanceof FORM_DATA) return entriesView(value as unknown as Iterable<[string, unknown]>);
  // Decoded, so `email=a%40b.com` is scanned as the address it is.
  if (SEARCH_PARAMS && value instanceof SEARCH_PARAMS) return entriesView(value as unknown as Iterable<[string, unknown]>);
  if (REQUEST && value instanceof REQUEST) {
    const request = value as unknown as Request;
    return { method: request.method, url: request.url, headers: request.headers };
  }
  if (RESPONSE && value instanceof RESPONSE) {
    const response = value as unknown as Response;
    return { status: response.status, statusText: response.statusText, url: response.url, headers: response.headers };
  }
  return undefined;
}

function entriesView(entries: Iterable<[string, unknown]>): Record<string, unknown> {
  const view: Record<string, unknown> = {};
  for (const [name, entry] of entries) {
    const prior = Object.prototype.hasOwnProperty.call(view, name) ? view[name] : undefined;
    const next = prior === undefined ? entry : Array.isArray(prior) ? [...prior, entry] : [prior, entry];
    Object.defineProperty(view, name, { value: next, writable: true, enumerable: true, configurable: true });
  }
  return view;
}

/**
 * The masked view of a Headers or FormData turned back into one. A Request or
 * Response stays the plain object its view is. So does a Headers whose masked
 * value a header cannot hold (a placeholder outside Latin-1), rather than fail.
 */
export function fromSlotView(original: object, masked: unknown): unknown {
  if (!masked || typeof masked !== 'object') return masked;
  const Rebuild = HEADERS && original instanceof HEADERS
    ? HEADERS
    : FORM_DATA && original instanceof FORM_DATA
      ? FORM_DATA
      : SEARCH_PARAMS && original instanceof SEARCH_PARAMS
        ? SEARCH_PARAMS
        : undefined;
  if (!Rebuild) return masked;
  try {
    const out = new (Rebuild as unknown as new () => { append(name: string, value: unknown): void })();
    // Walk the original's entries, so repeated names keep their order
    // (`q=1&a=2&q=3` stays in that order), taking each value from the view.
    const used = new Map<string, number>();
    const view = masked as Record<string, unknown>;
    for (const [name] of original as unknown as Iterable<[string, unknown]>) {
      const entry = view[name];
      const at = used.get(name) ?? 0;
      used.set(name, at + 1);
      out.append(name, Array.isArray(entry) ? entry[at] : entry);
    }
    return out;
  } catch {
    return masked;
  }
}

/**
 * The own enumerable properties a walk copies, each as a data descriptor. A
 * getter is read once, as JSON.stringify would read it, and its value is
 * walked like any other: copying the getter instead would let a later reader
 * call it and get the unmasked value, and leaving it out loses the field. A
 * getter that throws, and a setter alone, are left out.
 */
export function ownDataProperties(source: object, skipIndices = false): Array<[string | symbol, PropertyDescriptor]> {
  const out: Array<[string | symbol, PropertyDescriptor]> = [];
  for (const key of Reflect.ownKeys(source)) {
    if (skipIndices && typeof key === 'string' && (key === 'length' || INDEX.test(key))) continue;
    const descriptor = Object.getOwnPropertyDescriptor(source, key);
    if (!descriptor?.enumerable) continue;
    if ('value' in descriptor) {
      out.push([key, descriptor]);
      continue;
    }
    if (!descriptor.get) continue;
    let value: unknown;
    try {
      value = descriptor.get.call(source);
    } catch {
      continue;
    }
    out.push([key, { value, writable: true, enumerable: true, configurable: true }]);
  }
  return out;
}

/**
 * Clone and transform a JavaScript object graph without losing cycles, shared
 * references, Map/Set contents, symbol metadata, or custom prototypes.
 */
/**
 * A value that a path rule already replaced. The walk that follows unwraps it
 * without scanning it again, so a replacement is never redacted twice.
 */
export class PathHit {
  constructor(readonly value: unknown) {}
}

export function mapGraph(
  input: unknown,
  mapString: StringMapper,
  rule?: SensitiveRule,
  startHot = false,
): unknown {
  // A value reached under a sensitive key is cloned separately from the same
  // value reached elsewhere, so a shared reference can never carry an unmasked
  // copy into a sensitive position or a masked copy out of one.
  const seen = new WeakMap<object, unknown>();
  const seenHot = new WeakMap<object, unknown>();

  const hotText = (text: string): string => rule?.replace(text) ?? mapString(text);

  const walk = (value: unknown, hot = false, depth = 0): unknown => {
    if (typeof value === 'string') return hot ? hotText(value) : mapString(value);
    if (hot && (typeof value === 'number' || typeof value === 'bigint')) {
      return rule?.replace(numberText(value)) ?? value;
    }
    // A symbol or a function prints its description or its source, so under a
    // sensitive key it is masked like the text it prints as.
    if (hot && (typeof value === 'symbol' || typeof value === 'function')) {
      return rule?.replace(printedText(value)) ?? value;
    }
    if (!value || typeof value !== 'object') return value;
    if (depth >= MAX_GRAPH_DEPTH) throw graphTooDeep();
    const cache = hot ? seenHot : seen;
    // Plain objects are most of what a log record holds. Their prototype is
    // Object.prototype or null, so no instanceof check below can be true for
    // them; the two checks that read internal slots instead are kept.
    const proto = Object.getPrototypeOf(value);
    if ((proto === Object.prototype || proto === null) && !Array.isArray(value) && !ArrayBuffer.isView(value)) {
      const cached = cache.get(value);
      if (cached !== undefined) return cached;
      const out = Object.create(proto) as Record<PropertyKey, unknown>;
      cache.set(value, out);
      copyEnumerable(value, out, walk, hot, depth + 1, rule);
      return out;
    }
    if (value instanceof PathHit) return value.value;
    const cached = cache.get(value);
    if (cached !== undefined) return cached;

    if (hot && value instanceof RegExp) {
      const out = rule?.replace(String(value)) ?? value;
      cache.set(value, out);
      return out;
    }

    if (hot && (value instanceof ArrayBuffer || ArrayBuffer.isView(value))) {
      const out = rule?.replace(bytesText(value)) ?? value;
      cache.set(value, out);
      return out;
    }

    if (value instanceof Error) {
      const out = Object.create(Object.getPrototypeOf(value)) as Error;
      cache.set(value, out);
      const text = hot ? hotText : mapString;
      Object.defineProperties(out, {
        name: { value: value.name, writable: true, configurable: true },
        message: { value: text(value.message), writable: true, configurable: true },
        ...(typeof value.stack === 'string'
          ? { stack: { value: text(value.stack), writable: true, configurable: true } }
          : {}),
      });
      copyEnumerable(value, out, walk, hot, depth + 1, rule);
      for (const [key, descriptor] of errorChain(value)) {
        Object.defineProperty(out, key, { ...descriptor, value: walk(descriptor.value, hot, depth + 1) });
      }
      return out;
    }

    if (value instanceof URL) {
      // A masked URL is no longer a URL, so a sensitive one becomes its masked text.
      const out = hot ? hotText(value.toString()) : new URL(mapString(value.toString()));
      cache.set(value, out);
      return out;
    }

    if (isAtomicObject(value)) return value;

    const view = slotView(value);
    if (view) {
      const out = fromSlotView(value, walk(view, hot, depth + 1));
      cache.set(value, out);
      return out;
    }

    if (value instanceof Map) {
      const out = new Map<unknown, unknown>();
      cache.set(value, out);
      for (const [key, entry] of value) {
        const sensitive = hot || (typeof key === 'string' && rule !== undefined && rule.matches(key));
        out.set(walk(key, false, depth + 1), isLeft(rule, key, entry) ? entry : walk(entry, sensitive, depth + 1));
      }
      return out;
    }

    if (value instanceof Set) {
      const out = new Set<unknown>();
      cache.set(value, out);
      for (const entry of value) out.add(walk(entry, hot, depth + 1));
      return out;
    }

    if (Array.isArray(value)) {
      const out: unknown[] = new Array(value.length);
      cache.set(value, out);
      for (let i = 0; i < value.length; i++) {
        if (Object.prototype.hasOwnProperty.call(value, i)) out[i] = walk(value[i], hot, depth + 1);
      }
      copyEnumerable(value, out, walk, hot, depth + 1, rule, true);
      return out;
    }

    const out = Object.create(Object.getPrototypeOf(value)) as Record<PropertyKey, unknown>;
    cache.set(value, out);
    copyEnumerable(value, out, walk, hot, depth + 1, rule);
    return out;
  };

  try {
    return walk(input, startHot && rule !== undefined);
  } catch (error) {
    // A smaller stack than Node's default (a worker, a deep caller) can still
    // run out before the depth limit; that is the same limit, not a crash.
    if (isStackOverflow(error)) throw graphTooDeep();
    throw error;
  }
}

function copyEnumerable(
  source: object,
  target: object,
  walk: (value: unknown, hot: boolean, depth: number) => unknown,
  hot: boolean,
  depth: number,
  rule?: SensitiveRule,
  skipIndices = false,
): void {
  // A plain target has no setters except __proto__, so an ordinary data
  // property can be assigned instead of defined, which is several times faster.
  const proto = Object.getPrototypeOf(target);
  const plain = proto === Object.prototype || proto === null;
  for (const [key, descriptor] of ownDataProperties(source, skipIndices)) {
    const raw = descriptor.value as unknown;
    const next = isLeft(rule, key, raw) ? raw : walk(raw, hot || (typeof key === 'string' && rule !== undefined && rule.matches(key)), depth);
    if (plain && key !== '__proto__' && descriptor.writable && descriptor.configurable) {
      (target as Record<PropertyKey, unknown>)[key] = next;
    } else {
      Object.defineProperty(target, key, { ...descriptor, value: next });
    }
  }
}
