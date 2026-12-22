/**
 * OpenTelemetry processors that redact spans and log records before an
 * exporter sees them: attribute values, event and link attributes (exception
 * events included), the status message, and the body of a log record.
 *
 *   import { BatchSpanProcessor } from '@opentelemetry/sdk-trace-base';
 *   import { RedactingSpanProcessor } from 'flare-redact/otel';
 *
 *   const processor = new RedactingSpanProcessor(new BatchSpanProcessor(exporter), { preset: 'gdpr' });
 *
 * Each processor wraps the one that exports and hands it a redacted copy. The
 * span or log record the SDK holds is never written to, so a processor
 * registered next to this one, rather than inside it, still sees the
 * original. Attributes are redacted as one object, so the key counts:
 * `password`, `http.request.header.authorization` and `db.password` are masked
 * whatever their value looks like.
 *
 * Nothing here imports OpenTelemetry. The types below are the parts of its
 * interfaces this module reads, so the package keeps no runtime dependencies.
 *
 * Left as they are:
 * - Span names. OpenTelemetry asks for low-cardinality names (`GET /users/:id`,
 *   `chat gpt-4o`); backends group and sample by them, and a masked name would
 *   split one operation into many. Put data in attributes, where it is redacted.
 * - The resource (`service.name`, `host.name`, `process.command_args`) and the
 *   instrumentation scope. They are set once at start-up and shared by every
 *   span; configure what goes into them there.
 * - Trace and span ids, trace state, timestamps, kinds and status codes.
 */

import { compilePolicy, type RedactOptions } from './index.js';

/** OpenTelemetry attributes: a flat map from a dotted key to a value. */
export interface OtelAttributes {
  [key: string]: unknown;
}

/** A span event, such as the `exception` event `recordException()` adds. */
export interface SpanEventLike {
  name: string;
  attributes?: OtelAttributes;
}

export interface SpanLinkLike {
  context: unknown;
  attributes?: OtelAttributes;
}

/** The parts of an ended span (`ReadableSpan`) this module rewrites. */
export interface ReadableSpanLike {
  readonly name: string;
  readonly attributes: OtelAttributes;
  readonly events: ReadonlyArray<SpanEventLike>;
  readonly links: ReadonlyArray<SpanLinkLike>;
  readonly status: { code: number; message?: string };
}

/** A `SpanProcessor`, such as `BatchSpanProcessor` or `SimpleSpanProcessor`. */
export interface SpanProcessorLike {
  onStart(span: unknown, parentContext: unknown): void;
  onEnding?(span: unknown): void;
  onEnd(span: ReadableSpanLike): void;
  forceFlush(): Promise<void>;
  shutdown(): Promise<void>;
}

/** The parts of a log record (`SdkLogRecord`) this module rewrites. */
export interface LogRecordLike {
  readonly body?: unknown;
  readonly attributes?: OtelAttributes;
}

/** A `LogRecordProcessor`, such as `BatchLogRecordProcessor`. */
export interface LogRecordProcessorLike {
  onEmit(logRecord: LogRecordLike, context?: unknown): void;
  enabled?(options: unknown): boolean;
  forceFlush(options?: unknown): Promise<void>;
  shutdown(): Promise<void>;
}

export interface OtelRedactOptions extends RedactOptions {
  /**
   * Redact only these attributes and pass the rest through untouched. Each
   * entry is an exact key (`'gen_ai.prompt'`), a prefix ending in `*`
   * (`'gen_ai.*'`), or a RegExp. It applies to span, event, link and log
   * attributes; the status message and the log body are always redacted.
   * Default: every attribute.
   */
  attributeKeys?: ReadonlyArray<string | RegExp>;
}

type Plain = Record<string, unknown>;

const isObject = (value: unknown): value is Plain => typeof value === 'object' && value !== null;

/**
 * A copy of `original` with `changes` applied: same prototype, same own
 * properties, so the SDK's getters and methods (`spanContext()`, `duration`,
 * `resource`) still work on it. Building it from descriptors means a frozen
 * span, or one whose fields are getters, is copied without being written to.
 */
function derive<T extends object>(original: T, changes: Plain): T {
  const descriptors: PropertyDescriptorMap = Object.getOwnPropertyDescriptors(original);
  for (const key of Object.keys(changes)) {
    descriptors[key] = { value: changes[key], writable: true, enumerable: true, configurable: true };
  }
  return Object.create(Object.getPrototypeOf(original), descriptors) as T;
}

function keyFilter(list: ReadonlyArray<string | RegExp> | undefined): ((key: string) => boolean) | undefined {
  if (!list) return undefined;
  const exact = new Set<string>();
  const prefixes: string[] = [];
  const patterns: RegExp[] = [];
  for (const entry of list) {
    if (entry instanceof RegExp) patterns.push(entry);
    else if (entry.endsWith('*')) prefixes.push(entry.slice(0, -1));
    else exact.add(entry);
  }
  return (key) => exact.has(key)
    || prefixes.some((prefix) => key.startsWith(prefix))
    || patterns.some((pattern) => {
      pattern.lastIndex = 0;
      return pattern.test(key);
    });
}

/** The redaction both processors share, compiled once. */
function otelRedactor(opts: OtelRedactOptions) {
  const { attributeKeys, ...redactOptions } = opts;
  const policy = compilePolicy(redactOptions);
  const selected = keyFilter(attributeKeys);

  const attributes = (attrs: unknown): unknown => {
    if (!isObject(attrs) || Array.isArray(attrs)) return attrs;
    // As one object, not value by value: the key-name rule needs the key.
    if (!selected) return policy.redact({ ...attrs });
    const picked: Plain = {};
    for (const key of Object.keys(attrs)) if (selected(key)) picked[key] = attrs[key];
    const clean = policy.redact(picked) as Plain;
    const out: Plain = { ...attrs };
    for (const key of Object.keys(picked)) {
      if (Object.prototype.hasOwnProperty.call(clean, key)) out[key] = clean[key];
      else delete out[key];
    }
    return out;
  };

  /** Events and links: a copy with the attributes redacted, the rest kept. */
  const withAttributes = (items: unknown): unknown => {
    if (!Array.isArray(items)) return items;
    return items.map((item: unknown) => (isObject(item) && isObject(item.attributes) ? derive(item, { attributes: attributes(item.attributes) }) : item));
  };

  const span = <T extends ReadableSpanLike>(input: T): T => {
    const changes: Plain = {};
    if (isObject(input.attributes)) changes.attributes = attributes(input.attributes);
    if (Array.isArray(input.events)) changes.events = withAttributes(input.events);
    if (Array.isArray(input.links)) changes.links = withAttributes(input.links);
    const status = input.status;
    if (isObject(status) && typeof status.message === 'string' && status.message !== '') {
      changes.status = derive(status, { message: policy.redact(status.message) });
    }
    return derive(input, changes);
  };

  const logRecord = <T extends LogRecordLike>(input: T): T => {
    const changes: Plain = {};
    if (isObject(input.attributes)) changes.attributes = attributes(input.attributes);
    const body = input.body;
    // A string, a map or a list; bytes and numbers are left alone.
    if (typeof body === 'string' || (isObject(body) && !ArrayBuffer.isView(body))) changes.body = policy.redact(body);
    return derive(input, changes);
  };

  return { span, logRecord };
}

/**
 * Wrap the span processor that exports (usually a `BatchSpanProcessor`) so
 * every span it receives is redacted first.
 *
 *   new NodeTracerProvider({
 *     spanProcessors: [new RedactingSpanProcessor(new BatchSpanProcessor(exporter), { preset: 'gdpr' })],
 *   });
 */
export class RedactingSpanProcessor {
  readonly #next: SpanProcessorLike;
  readonly #redact: ReturnType<typeof otelRedactor>;

  constructor(next: SpanProcessorLike, opts: OtelRedactOptions = {}) {
    this.#next = next;
    this.#redact = otelRedactor(opts);
  }

  /** Passed on unchanged: the span is still being recorded. */
  onStart(span: unknown, parentContext: unknown): void {
    this.#next.onStart(span, parentContext);
  }

  /** Passed on unchanged, for processors that still add attributes here. */
  onEnding(span: unknown): void {
    this.#next.onEnding?.(span);
  }

  onEnd(span: ReadableSpanLike): void {
    this.#next.onEnd(this.#redact.span(span));
  }

  forceFlush(): Promise<void> {
    return this.#next.forceFlush();
  }

  shutdown(): Promise<void> {
    return this.#next.shutdown();
  }
}

/**
 * Wrap the log record processor that exports (usually a
 * `BatchLogRecordProcessor`) so every record it receives has its body and
 * attributes redacted first.
 *
 *   new LoggerProvider({
 *     processors: [new RedactingLogRecordProcessor(new BatchLogRecordProcessor({ exporter }), { preset: 'gdpr' })],
 *   });
 */
export class RedactingLogRecordProcessor {
  readonly #next: LogRecordProcessorLike;
  readonly #redact: ReturnType<typeof otelRedactor>;

  constructor(next: LogRecordProcessorLike, opts: OtelRedactOptions = {}) {
    this.#next = next;
    this.#redact = otelRedactor(opts);
  }

  onEmit(logRecord: LogRecordLike, context?: unknown): void {
    this.#next.onEmit(this.#redact.logRecord(logRecord), context);
  }

  /** The wrapped processor decides, so its severity or scope filter still applies. */
  enabled(options: unknown): boolean {
    return this.#next.enabled ? this.#next.enabled(options) : true;
  }

  forceFlush(options?: unknown): Promise<void> {
    return this.#next.forceFlush(options);
  }

  shutdown(): Promise<void> {
    return this.#next.shutdown();
  }
}

/** Redact one ended span outside a processor, for a custom exporter. */
export function redactSpan<T extends ReadableSpanLike>(span: T, opts: OtelRedactOptions = {}): T {
  return otelRedactor(opts).span(span);
}

/** Redact one log record outside a processor, for a custom exporter. */
export function redactLogRecord<T extends LogRecordLike>(logRecord: T, opts: OtelRedactOptions = {}): T {
  return otelRedactor(opts).logRecord(logRecord);
}
