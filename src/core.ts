/**
 * The redaction API itself: redact, scan and compiled policies over strings and
 * structures. Shared by `flare-redact` and `flare-redact/lite`; it never loads
 * entity recognition on its own.
 */
import { SENSITIVE_KEY_DETECTOR, SENSITIVE_PATH_DETECTOR } from './detectors.js';
import { createVault } from './vault.js';
import {
  bytesText,
  errorChain,
  graphTooDeep,
  isAtomicObject,
  mapGraph,
  MAX_GRAPH_DEPTH,
  numberText,
  printedText,
  ownDataProperties,
  PathHit,
  slotView,
  type SensitiveRule,
} from './graph.js';
import { applyPaths, compilePaths, REMOVE, type CompiledPath } from './paths.js';
import { CONSOLE_METHODS, printedArgs, type ConsoleMethod } from './printf.js';
import {
  resolveDetectors,
  keyMatcher,
  allowMatcher,
  makeReplacer,
  scanString,
  redactString,
  type RedactOptions,
  type Finding,
  type Hit,
} from './engine.js';


interface PreparedPolicy {
  opts: RedactOptions;
  dets: ReturnType<typeof resolveDetectors>;
  allow: ReturnType<typeof allowMatcher>;
  replace: ReturnType<typeof makeReplacer>;
  matchKey: ReturnType<typeof keyMatcher>;
  paths: CompiledPath[] | undefined;
}

function preparePolicy(opts: RedactOptions): PreparedPolicy {
  return {
    opts,
    dets: resolveDetectors(opts),
    allow: allowMatcher(opts),
    replace: makeReplacer(opts),
    matchKey: keyMatcher(opts),
    paths: compilePaths(opts.paths),
  };
}

/**
 * Apply the policy's path rules: each matched value is replaced (or removed with
 * `remove: true`) and wrapped so the walk that follows does not scan it again.
 */
function withPaths(input: unknown, policy: PreparedPolicy): unknown {
  const { paths, opts, allow, replace } = policy;
  if (!paths) return input;
  return applyPaths(input, paths, (value) => {
    if (opts.remove) return REMOVE;
    if (value === undefined || value === null) return value;
    if (typeof value === 'string') {
      return new PathHit(allow(value) ? value : replace(value, SENSITIVE_PATH_DETECTOR));
    }
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return new PathHit(replace(String(value), SENSITIVE_PATH_DETECTOR));
    }
    return new PathHit(typeof opts.mask === 'string' ? opts.mask : '***');
  });
}

/**
 * For scans: wrap each matched value so the walk reports it as one finding. A
 * string the allowlist keeps is one redact() leaves as it is, unscanned, so the
 * scan drops it too instead of reporting it.
 */
function markPaths(input: unknown, policy: PreparedPolicy): unknown {
  const { paths, allow } = policy;
  if (!paths) return input;
  return applyPaths(input, paths, (value) => {
    if (value === undefined || value === null) return value;
    if (typeof value === 'string' && allow(value)) return undefined;
    return new PathHit(value);
  });
}

function pathFinding(path: string, value: unknown, includeValues: boolean | undefined): Finding {
  return {
    detector: SENSITIVE_PATH_DETECTOR.id,
    label: SENSITIVE_PATH_DETECTOR.label,
    why: `Value at a redacted path ("${path}").`,
    ...(includeValues && typeof value === 'string' ? { value } : {}),
    path,
    risk: 'critical',
    confidence: 1,
  };
}

function redactPrepared<T>(input: T, policy: PreparedPolicy): T {
  const { opts, dets, allow, replace, matchKey } = policy;
  return mapGraph(
    withPaths(input, policy),
    (value) => redactString(value, dets, allow, replace, opts),
    sensitiveRule(policy),
  ) as T;
}

/** Spec section 9: what replaces a value under a sensitive key. */
function sensitiveRule(policy: PreparedPolicy): SensitiveRule {
  const { allow, replace, matchKey } = policy;
  return {
    matches: matchKey,
    replace: (text) => (allow(text) ? undefined : replace(text, SENSITIVE_KEY_DETECTOR)),
  };
}

export function redact<T>(input: T, opts: RedactOptions = {}): T {
  return redactPrepared(input, preparePolicy(opts));
}

async function resolvedSemanticOptions(text: string, opts: RedactOptions): Promise<RedactOptions> {
  if (!opts.semanticProvider) return opts;
  const findings = await opts.semanticProvider.detect(text);
  return { ...opts, semanticProvider: { detect: () => findings } };
}

/**
 * Async counterpart for local ML/NER providers whose `detect()` returns a
 * Promise. It walks the graph with the same walker as redact(): once to collect
 * the strings the detectors will read, then, with each string's provider
 * findings in hand, once more to build the copy. So it keeps every type redact()
 * keeps; a Promise, WeakMap or WeakSet is passed through, never awaited or copied.
 */
async function redactAsyncPrepared<T>(input: T, policy: PreparedPolicy): Promise<T> {
  const { opts, dets, allow, replace } = policy;
  const rule = sensitiveRule(policy);
  const prepared = withPaths(input, policy);

  // Under a sensitive key a string is replaced whole unless the allowlist keeps
  // it; only the kept ones reach the detectors, so only those are collected.
  const texts = new Set<string>();
  const collect: SensitiveRule = { matches: rule.matches, replace: (text) => (allow(text) ? undefined : text) };
  mapGraph(prepared, (text) => {
    texts.add(text);
    return text;
  }, collect);

  const redacted = new Map<string, string>();
  for (const text of texts) {
    redacted.set(text, redactString(text, dets, allow, replace, await resolvedSemanticOptions(text, opts)));
  }
  // A getter that returns a new string on its second read is redacted without
  // the provider rather than left as it is.
  const offline: RedactOptions = { ...opts, semanticProvider: undefined };
  return mapGraph(
    prepared,
    (text) => redacted.get(text) ?? redactString(text, dets, allow, replace, offline),
    rule,
  ) as T;
}

/** Async counterpart for local ML/NER providers whose `detect()` returns a Promise. */
export async function redactAsync<T>(input: T, opts: RedactOptions = {}): Promise<T> {
  return redactAsyncPrepared(input, preparePolicy(opts));
}

/**
 * Findings for a value stored under a sensitive key (spec section 9): one
 * `sensitive_key` finding for each string, number or binary value inside it,
 * at any depth. Strings the allowlist keeps (and Map keys, which are names) are
 * returned so the caller scans them like any other string.
 */
function sensitiveFindings(
  value: unknown,
  path: string,
  key: string,
  policy: PreparedPolicy,
  out: Finding[],
  seen: WeakSet<object>,
  depth = 0,
): Array<[string, string]> {
  const { allow, opts } = policy;
  const rest: Array<[string, string]> = [];
  const push = (text: string, at: string) => {
    out.push({
      detector: 'sensitive_key',
      label: 'Sensitive field',
      why: `Value stored under a sensitive field name ("${key}").`,
      ...(opts.includeValues ? { value: text } : {}),
      path: at,
      risk: 'critical',
      confidence: 0.98,
    });
  };
  const visit = (v: unknown, at: string, depth: number): void => {
    if (typeof v === 'string') {
      if (allow(v)) rest.push([v, at]);
      else push(v, at);
      return;
    }
    if (typeof v === 'number' || typeof v === 'bigint') {
      const text = numberText(v);
      if (!allow(text)) push(text, at);
      return;
    }
    if (typeof v === 'symbol' || typeof v === 'function' || v instanceof RegExp) {
      const text = typeof v === 'symbol' || typeof v === 'function' ? printedText(v) : String(v);
      if (!allow(text)) push(text, at);
      return;
    }
    if (!v || typeof v !== 'object') return;
    if (depth >= MAX_GRAPH_DEPTH) throw graphTooDeep();
    if (v instanceof PathHit) {
      out.push(pathFinding(at, v.value, opts.includeValues));
      return;
    }
    if (seen.has(v)) return;
    seen.add(v);
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
      const text = bytesText(v);
      if (!allow(text)) push(text, at);
      return;
    }
    if (v instanceof URL) {
      visit(v.toString(), at, depth + 1);
      return;
    }
    if (isAtomicObject(v)) return;
    const view = slotView(v);
    if (view) {
      visit(view, at, depth + 1);
      return;
    }
    if (v instanceof Error) {
      visit(v.message, `${at}.message`, depth + 1);
      for (const [name, descriptor] of errorChain(v)) visit(descriptor.value, `${at}.${name}`, depth + 1);
    }
    if (v instanceof Map) {
      let index = 0;
      for (const [k, entry] of v) {
        if (typeof k === 'string') rest.push([k, `${at}.<map-key:${index}>`]);
        visit(entry, `${at}.<map-value:${index}>`, depth + 1);
        index++;
      }
      return;
    }
    if (v instanceof Set) {
      let index = 0;
      for (const entry of v) visit(entry, `${at}[${index++}]`, depth + 1);
      return;
    }
    if (Array.isArray(v)) {
      v.forEach((entry, i) => visit(entry, `${at}[${i}]`, depth + 1));
      return;
    }
    for (const [k, descriptor] of ownDataProperties(v)) {
      visit(descriptor.value, `${at}.${typeof k === 'symbol' ? `[${String(k)}]` : k}`, depth + 1);
    }
  };
  visit(value, path, depth);
  return rest;
}

function scanPrepared(input: unknown, policy: PreparedPolicy): Finding[] {
  const { opts, dets, allow, matchKey } = policy;
  const out: Finding[] = [];
  const seen = new WeakSet<object>();
  const seenHot = new WeakSet<object>();

  const push = (h: Hit, location: { line: number; column: number }, path?: string) => {
    const { det: _det, ...f } = h;
    const safe = opts.includeValues ? f : withoutValue(f);
    out.push(path ? { ...safe, ...location, path } : { ...safe, ...location });
  };

  const walk = (value: unknown, path: string, depth = 0): void => {
    if (typeof value === 'string') {
      const hits = scanString(value, dets, allow, opts);
      let cursor = 0;
      let line = 1;
      let lineStart = 0;
      for (const h of hits) {
        const start = h.start ?? 0;
        while (cursor < start) {
          if (value.charCodeAt(cursor) === 10) {
            line++;
            lineStart = cursor + 1;
          }
          cursor++;
        }
        push(h, { line, column: start - lineStart + 1 }, path || undefined);
      }
    } else if (value && typeof value === 'object') {
      if (depth >= MAX_GRAPH_DEPTH) throw graphTooDeep();
      if (seen.has(value)) return;
      seen.add(value);
      if (value instanceof Error) {
        walk(value.message, path ? `${path}.message` : 'message', depth + 1);
        for (const [key, descriptor] of errorChain(value)) walk(descriptor.value, path ? `${path}.${key}` : key, depth + 1);
      }
      if (value instanceof URL) {
        walk(value.toString(), path, depth + 1);
        return;
      }
      if (value instanceof Map) {
        let index = 0;
        for (const [key, entry] of value) {
          walk(key, `${path}.<map-key:${index}>`, depth + 1);
          const at = `${path}.<map-value:${index}>`;
          if (typeof key === 'string' && matchKey(key)) {
            for (const [text, p] of sensitiveFindings(entry, at, key, policy, out, seenHot, depth + 1)) walk(text, p, depth + 1);
          } else {
            walk(entry, at, depth + 1);
          }
          index++;
        }
        return;
      }
      if (value instanceof Set) {
        let index = 0;
        for (const entry of value) walk(entry, `${path}[${index++}]`, depth + 1);
        return;
      }
      if (isAtomicObject(value)) return;
      const view = slotView(value);
      if (view) {
        walk(view, path, depth + 1);
        return;
      }
    }
    if (Array.isArray(value)) {
      value.forEach((v, i) => {
        if (v instanceof PathHit) out.push(pathFinding(`${path}[${i}]`, v.value, opts.includeValues));
        else walk(v, `${path}[${i}]`, depth + 1);
      });
    } else if (value && typeof value === 'object') {
      for (const [key, descriptor] of ownDataProperties(value)) {
        const v = descriptor.value as unknown;
        const name = typeof key === 'symbol' ? `[${String(key)}]` : key;
        const child = path ? `${path}.${name}` : name;
        if (v instanceof PathHit) {
          out.push(pathFinding(child, v.value, opts.includeValues));
        } else if (typeof key === 'string' && matchKey(key)) {
          for (const [text, at] of sensitiveFindings(v, child, key, policy, out, seenHot, depth + 1)) walk(text, at, depth + 1);
        } else {
          walk(v, child, depth + 1);
        }
      }
    }
  };

  walk(markPaths(input, policy), '');
  return out;
}

export function scan(input: unknown, opts: RedactOptions = {}): Finding[] {
  return scanPrepared(input, preparePolicy(opts));
}

function withoutValue(finding: Omit<Hit, 'det'>): Finding {
  const { value: _value, ...safe } = finding;
  return safe;
}

/** Async counterpart for local ML/NER providers whose `detect()` returns a Promise. */
async function scanAsyncPrepared(input: unknown, policy: PreparedPolicy): Promise<Finding[]> {
  const { opts, dets, allow, matchKey } = policy;
  const out: Finding[] = [];
  const seen = new WeakSet<object>();
  const seenHot = new WeakSet<object>();

  const walk = async (value: unknown, path: string, depth = 0): Promise<void> => {
    if (typeof value === 'string') {
      const localOpts = await resolvedSemanticOptions(value, opts);
      const hits = scanString(value, dets, allow, localOpts);
      let cursor = 0;
      let line = 1;
      let lineStart = 0;
      for (const h of hits) {
        const start = h.start ?? 0;
        while (cursor < start) {
          if (value.charCodeAt(cursor) === 10) {
            line++;
            lineStart = cursor + 1;
          }
          cursor++;
        }
        const { det: _det, ...finding } = h;
        const located = {
          ...(opts.includeValues ? finding : withoutValue(finding)),
          line,
          column: start - lineStart + 1,
        };
        out.push(path ? { ...located, path } : located);
      }
    } else if (value && typeof value === 'object') {
      if (depth >= MAX_GRAPH_DEPTH) throw graphTooDeep();
      if (seen.has(value)) return;
      seen.add(value);
      if (value instanceof Error) {
        await walk(value.message, path ? `${path}.message` : 'message', depth + 1);
        for (const [key, descriptor] of errorChain(value)) await walk(descriptor.value, path ? `${path}.${key}` : key, depth + 1);
      }
      if (value instanceof URL) {
        await walk(value.toString(), path, depth + 1);
        return;
      }
      if (value instanceof Map) {
        let index = 0;
        for (const [key, entry] of value) {
          await walk(key, `${path}.<map-key:${index}>`, depth + 1);
          const at = `${path}.<map-value:${index}>`;
          if (typeof key === 'string' && matchKey(key)) {
            for (const [text, p] of sensitiveFindings(entry, at, key, policy, out, seenHot, depth + 1)) await walk(text, p, depth + 1);
          } else {
            await walk(entry, at, depth + 1);
          }
          index++;
        }
        return;
      }
      if (value instanceof Set) {
        let index = 0;
        for (const entry of value) await walk(entry, `${path}[${index++}]`, depth + 1);
        return;
      }
      if (isAtomicObject(value)) return;
      const view = slotView(value);
      if (view) {
        await walk(view, path, depth + 1);
        return;
      }
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const v = value[i] as unknown;
        if (v instanceof PathHit) out.push(pathFinding(`${path}[${i}]`, v.value, opts.includeValues));
        else await walk(v, `${path}[${i}]`, depth + 1);
      }
    } else if (value && typeof value === 'object') {
      for (const [key, descriptor] of ownDataProperties(value)) {
        const v = descriptor.value as unknown;
        const name = typeof key === 'symbol' ? `[${String(key)}]` : key;
        const child = path ? `${path}.${name}` : name;
        if (v instanceof PathHit) {
          out.push(pathFinding(child, v.value, opts.includeValues));
        } else if (typeof key === 'string' && matchKey(key)) {
          for (const [text, at] of sensitiveFindings(v, child, key, policy, out, seenHot, depth + 1)) await walk(text, at, depth + 1);
        } else {
          await walk(v, child, depth + 1);
        }
      }
    }
  };

  await walk(markPaths(input, policy), '');
  return out;
}

export async function scanAsync(input: unknown, opts: RedactOptions = {}): Promise<Finding[]> {
  return scanAsyncPrepared(input, preparePolicy(opts));
}
export async function isCleanAsync(input: unknown, opts: RedactOptions = {}): Promise<boolean> {
  return (await scanAsync(input, opts)).length === 0;
}

export function isClean(input: unknown, opts: RedactOptions = {}): boolean {
  return scan(input, opts).length === 0;
}

export function summary(
  input: unknown,
  opts: RedactOptions = {},
): { total: number; byDetector: Record<string, number>; byRisk: Record<string, number> } {
  return summarizeFindings(scan(input, opts));
}

function summarizeFindings(
  findings: Finding[],
): { total: number; byDetector: Record<string, number>; byRisk: Record<string, number> } {
  const byDetector: Record<string, number> = {};
  const byRisk: Record<string, number> = {};
  for (const f of findings) {
    byDetector[f.detector] = (byDetector[f.detector] ?? 0) + 1;
    byRisk[f.risk] = (byRisk[f.risk] ?? 0) + 1;
  }
  return { total: findings.length, byDetector, byRisk };
}

/**
 * Bind one set of options into a policy you reuse everywhere: in code, on a
 * logger, in HTTP, in front of an LLM. `options` is the same object every
 * adapter (`flare-redact/pino`, `/winston`, `/http`, `/llm`) accepts, so a
 * secret is masked the same way across your whole system.
 */
export function compilePolicy(opts: RedactOptions = {}) {
  const policy = preparePolicy(opts);
  return {
    options: opts,
    redact: <T>(input: T) => redactPrepared(input, policy),
    redactAsync: <T>(input: T) => redactAsyncPrepared(input, policy),
    scan: (input: unknown) => scanPrepared(input, policy),
    scanAsync: (input: unknown) => scanAsyncPrepared(input, policy),
    isClean: (input: unknown) => scanPrepared(input, policy).length === 0,
    isCleanAsync: async (input: unknown) => (await scanAsyncPrepared(input, policy)).length === 0,
    summary: (input: unknown) => summarizeFindings(scanPrepared(input, policy)),
    vault: () => createVault(opts),
    wrapConsole: (target?: Console) => wrapConsole(opts, target),
  };
}

/** Backward-compatible name for a precompiled reusable policy. */
export const createRedactor = compilePolicy;

/** Alias for {@link createRedactor}, read as "define the masking policy once". */
export const definePolicy = compilePolicy;

type LogFn = (...args: unknown[]) => void;

/**
 * Redact every console method that prints data: log, info, warn, error, debug,
 * trace, dir, dirxml, table, assert, group, groupCollapsed and timeLog. Returns
 * a function that puts the original methods back.
 */
export function wrapConsole(opts: RedactOptions = {}, target: Console = console): () => void {
  const sink = target as unknown as Partial<Record<ConsoleMethod, LogFn>>;
  const policy = preparePolicy(opts);
  const original = new Map<ConsoleMethod, LogFn>();
  for (const name of CONSOLE_METHODS) {
    const method = sink[name];
    if (typeof method !== 'function') continue;
    const fn = method.bind(target) as LogFn;
    original.set(name, method);
    sink[name] = (...args: unknown[]) => fn(...printedArgs(name, args, (a) => redactPrepared(a, policy)));
  }
  return () => {
    for (const [name, fn] of original) sink[name] = fn;
  };
}
