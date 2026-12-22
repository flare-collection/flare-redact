/**
 * Gateway configuration: a file, environment variables, and command-line flags,
 * merged in that order of increasing precedence and then validated once.
 *
 * The defaults are the safe ones. The listener binds to loopback, the `/v1` API
 * refuses unauthenticated calls as soon as a token exists, bodies are capped,
 * and an upstream must be an explicit absolute `http(s)` URL — a redaction proxy
 * that can be pointed anywhere by a header is an open relay.
 */

import { createAgentFlow, type AgentFlowLimits, type AgentFlowSinkPolicy } from '../agent.js';
import type { RedactOptions } from '../index.js';
import { presetTags } from '../engine.js';
import { compilePaths } from '../paths.js';

export interface ListenConfig {
  host: string;
  port: number;
}

export interface RequestRedactionConfig {
  /**
   * JSON paths to redact, e.g. `["messages[*].content", "input", "prompt"]`.
   * Omit to redact every string in the body — safest, and the default.
   */
  paths?: string[];
  /** Set false to forward request bodies untouched (response restore still works). */
  enabled: boolean;
  /**
   * Also redact `application/x-www-form-urlencoded` values and plain text.
   * A body that is a JSON object or array is redacted as JSON whatever its
   * Content-Type says, and the text parts of a `multipart/*` body are always
   * redacted, so neither depends on this.
   */
  nonJson: boolean;
}

export interface ResponseRestorationConfig {
  /**
   * Put the originals back into the upstream's answer. This is what makes the
   * proxy transparent: the model sees placeholders, your app sees real data.
   */
  enabled: boolean;
  /**
   * How a placeholder inside a streamed response is replaced. `json` reads each
   * SSE event's JSON, restores every streamed field (split placeholders
   * included) and escapes for that field's own JSON, such as tool-call
   * arguments, before the event is written back: what every LLM streaming API
   * puts on the wire. `none` substitutes verbatim in the raw bytes.
   */
  streamEscape: 'json' | 'none';
}

export interface RouteConfig {
  /** Stable name used in logs and metrics. Defaults to the prefix. */
  name: string;
  /** Path prefix this route claims, e.g. `/openai`. `/` is the catch-all. */
  prefix: string;
  /** Absolute upstream origin, e.g. `https://api.openai.com`. */
  upstream: string;
  /** Remove `prefix` before forwarding. Default: true for anything but `/`. */
  stripPrefix: boolean;
  /** Policy overrides layered on top of the gateway-wide policy. */
  policy?: RedactOptions;
  request: RequestRedactionConfig;
  response: ResponseRestorationConfig;
  /** Extra headers to set on the upstream request, e.g. a vendor API version. */
  headers?: Record<string, string>;
}

export interface GatewayConfig {
  listen: ListenConfig;
  /** Bearer token required by `/v1`. Unset means the API is open — loopback only. */
  token?: string;
  policy: RedactOptions;
  routes: RouteConfig[];
  /**
   * Vault sessions: how long one lives unused, how many are kept at once, and
   * how many placeholders one may hold before it refuses to redact more.
   */
  sessions: { ttlMs: number; max: number; maxEntries: number };
  /** Operator-owned FlareFlow policy exposed through authenticated /v1/flows endpoints. */
  agentFlow: {
    enabled: boolean;
    sinks: Readonly<Record<string, AgentFlowSinkPolicy>>;
    limits: Partial<AgentFlowLimits>;
    ttlMs: number;
    max: number;
  };
  /**
   * `maxResponseBytes` caps an upstream response the gateway holds in memory to
   * restore it, and a single streamed event; a passthrough stream is not held.
   */
  limits: { maxBodyBytes: number; maxResponseBytes: number; requestTimeoutMs: number };
  /** Count findings per detector for logs and metrics. Costs one extra scan. */
  auditFindings: boolean;
  metrics: boolean;
  log: 'silent' | 'info' | 'debug';
  /**
   * Placeholders on proxy routes. With `stable` (the default) a value gets the
   * same placeholder in every request from the same caller, so an agent that
   * resends its conversation each turn sends the same text, the provider's
   * prompt cache keeps working, and the model sees one token per value. The
   * token is an HMAC keyed by `key` and the caller's credential header;
   * without a `key` the gateway draws one at start, so tokens change when it
   * restarts. Each request still restores only the values it sent.
   */
  placeholders: { stable: boolean; key?: string };
}

export class GatewayConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GatewayConfigError';
  }
}

export const DEFAULT_PORT = 8787;

const DEFAULTS: GatewayConfig = {
  listen: { host: '127.0.0.1', port: DEFAULT_PORT },
  policy: {},
  routes: [],
  sessions: { ttlMs: 30 * 60_000, max: 10_000, maxEntries: 10_000 },
  agentFlow: { enabled: false, sinks: {}, limits: {}, ttlMs: 30 * 60_000, max: 10_000 },
  limits: { maxBodyBytes: 8 * 1024 * 1024, maxResponseBytes: 32 * 1024 * 1024, requestTimeoutMs: 120_000 },
  auditFindings: true,
  metrics: true,
  log: 'info',
  placeholders: { stable: true },
};

/** The longest delay a Node timer keeps: a larger one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;
/** The most bytes the gateway will hold for one body: 1 GiB. */
const MAX_BUFFER_BYTES = 1024 * 1024 * 1024;

/** Paths the gateway answers itself; a route may not claim them. */
export const RESERVED_PREFIXES = ['/healthz', '/readyz', '/metrics', '/v1/'];

/** A route as written in a config file: everything but `upstream` is optional. */
export type RawRoute = Partial<Omit<RouteConfig, 'request' | 'response'>> & {
  request?: Partial<RequestRedactionConfig>;
  response?: Partial<ResponseRestorationConfig>;
};

export interface RawConfig {
  listen?: Partial<ListenConfig>;
  token?: string;
  policy?: RedactOptions;
  routes?: RawRoute[];
  upstream?: string;
  sessions?: Partial<GatewayConfig['sessions']>;
  agentFlow?: Partial<GatewayConfig['agentFlow']> & { limits?: Partial<AgentFlowLimits> };
  limits?: Partial<GatewayConfig['limits']>;
  auditFindings?: boolean;
  metrics?: boolean;
  log?: GatewayConfig['log'];
  placeholders?: Partial<GatewayConfig['placeholders']>;
}

function normaliseUpstream(value: string, where: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new GatewayConfigError(`${where}: upstream must be an absolute URL, received ${JSON.stringify(value)}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new GatewayConfigError(`${where}: upstream must use http or https, received ${url.protocol}`);
  }
  if (url.search || url.hash) {
    throw new GatewayConfigError(`${where}: upstream must not carry a query string or fragment`);
  }
  // Keep any base path, drop the trailing slash so joining is unambiguous.
  return (url.origin + url.pathname).replace(/\/$/, '');
}

function normalisePrefix(value: string, where: string): string {
  if (!value.startsWith('/')) throw new GatewayConfigError(`${where}: prefix must start with "/"`);
  const trimmed = value.length > 1 ? value.replace(/\/$/, '') : '/';
  for (const reserved of RESERVED_PREFIXES) {
    if (reserved.startsWith(trimmed === '/' ? '/x' : trimmed)) {
      throw new GatewayConfigError(
        `${where}: prefix ${JSON.stringify(trimmed)} would shadow the gateway's own ${reserved} endpoint`,
      );
    }
  }
  return trimmed;
}

function normaliseRoute(raw: RawRoute, index: number): RouteConfig {
  const where = `routes[${index}]`;
  if (!raw.upstream) throw new GatewayConfigError(`${where}: upstream is required`);
  const prefix = normalisePrefix(raw.prefix ?? '/', where);
  return {
    name: raw.name ?? prefix,
    prefix,
    upstream: normaliseUpstream(raw.upstream, where),
    stripPrefix: raw.stripPrefix ?? prefix !== '/',
    ...(raw.policy ? { policy: raw.policy } : {}),
    request: {
      enabled: raw.request?.enabled ?? true,
      nonJson: raw.request?.nonJson ?? false,
      ...(raw.request?.paths?.length ? { paths: raw.request.paths } : {}),
    },
    response: {
      enabled: raw.response?.enabled ?? true,
      streamEscape: raw.response?.streamEscape ?? 'json',
    },
    ...(raw.headers ? { headers: raw.headers } : {}),
  };
}

function positiveInteger(value: string | undefined, where: string): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new GatewayConfigError(`${where} must be a positive integer, received ${JSON.stringify(value)}`);
  }
  return parsed;
}

/** The fields of `values` that are set. */
function defined<T extends Record<string, number | undefined>>(values: T): Partial<Record<keyof T, number>> {
  const out: Partial<Record<keyof T, number>> = {};
  for (const [key, value] of Object.entries(values)) if (value !== undefined) out[key as keyof T] = value;
  return out;
}

/**
 * A count or a duration from a config file: a whole number from 1 to `max`.
 * JSON gives no types, so `"30000"`, `-1`, `0.5` and `1e400` are refused here
 * rather than turning into a limit that never trips or always does.
 */
function boundedInteger(value: unknown, where: string, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0 || value > max) {
    throw new GatewayConfigError(
      `${where} must be a whole number from 1 to ${max.toLocaleString('en-US')}, received ${JSON.stringify(value)}`,
    );
  }
  return value;
}

const MODES = new Set(['mask', 'label', 'hash', 'pseudonym', 'surrogate', 'fpe']);
const KEYED_MODES = new Set(['hash', 'pseudonym', 'surrogate', 'fpe']);
const LIMIT_FIELDS = new Set(['maxInputLength', 'maxFindings']);

/**
 * What is wrong with a policy, or undefined when nothing is. The gateway runs
 * this on its own policy at startup and on every policy a client sends, so an
 * unknown mode, a keyed mode with no key, a path that does not parse or a limit
 * that is not a positive whole number is refused up front, instead of quietly
 * falling back to masking or failing later as an internal error.
 */
export function policyProblem(policy: RedactOptions): string | undefined {
  try {
    presetTags(policy.preset);
  } catch (error) {
    return (error as Error).message;
  }
  const { mode, mask, paths, limits } = policy as Record<string, unknown>;
  if (mode !== undefined && (typeof mode !== 'string' || !MODES.has(mode))) {
    return `mode must be one of ${[...MODES].join(', ')}, received ${JSON.stringify(mode)}`;
  }
  if (typeof mode === 'string' && KEYED_MODES.has(mode) && mask === undefined
    && !policy.transformSecret && !policy.hashSalt) {
    return `mode "${mode}" needs a transformSecret, and none is configured on the gateway`;
  }
  if (mask !== undefined && typeof mask !== 'string' && typeof mask !== 'function') {
    return 'mask must be a string';
  }
  if (paths !== undefined) {
    if (!Array.isArray(paths)) return 'paths must be an array of path strings';
    try {
      compilePaths(paths as string[]);
    } catch (error) {
      return (error as Error).message;
    }
  }
  if (limits !== undefined) {
    if (typeof limits !== 'object' || limits === null || Array.isArray(limits)) return 'limits must be an object';
    for (const [name, value] of Object.entries(limits)) {
      if (!LIMIT_FIELDS.has(name)) return `limits.${name} is not a known limit`;
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
        return `limits.${name} must be a positive whole number, received ${JSON.stringify(value)}`;
      }
    }
  }
  return undefined;
}

function csv(value: string | undefined): string[] | undefined {
  if (!value) return undefined;
  const items = value.split(',').map((item) => item.trim()).filter(Boolean);
  return items.length ? items : undefined;
}

/** Environment overrides, for the container case where a file is inconvenient. */
const REPLACEMENT_MODES = new Set(['mask', 'label', 'hash', 'pseudonym', 'surrogate', 'fpe']);

export function configFromEnv(env: NodeJS.ProcessEnv): RawConfig {
  const raw: RawConfig = {};
  const host = env.FLARE_GATEWAY_HOST;
  const port = positiveInteger(env.FLARE_GATEWAY_PORT, 'FLARE_GATEWAY_PORT');
  if (host || port) raw.listen = { ...(host ? { host } : {}), ...(port ? { port } : {}) };
  if (env.FLARE_GATEWAY_TOKEN) raw.token = env.FLARE_GATEWAY_TOKEN;
  if (env.FLARE_UPSTREAM) raw.upstream = env.FLARE_UPSTREAM;

  const policy: RedactOptions = {};
  const only = csv(env.FLARE_REDACT_ONLY);
  const enable = csv(env.FLARE_REDACT_ENABLE);
  const disable = csv(env.FLARE_REDACT_DISABLE);
  if (only) policy.only = only;
  if (enable) policy.enable = enable;
  if (disable) policy.disable = disable;
  if (env.FLARE_REDACT_PRESET) policy.preset = env.FLARE_REDACT_PRESET as RedactOptions['preset'];
  // FLARE_GATEWAY_MODE picks the replacement. FLARE_REDACT_MODE also means
  // enforce | shadow | audit for `--import flare-redact/register`, so the
  // gateway reads it only when it holds a replacement mode, and an app's
  // FLARE_REDACT_MODE=shadow no longer stops the gateway from starting.
  const legacyMode = env.FLARE_REDACT_MODE && REPLACEMENT_MODES.has(env.FLARE_REDACT_MODE) ? env.FLARE_REDACT_MODE : undefined;
  const mode = env.FLARE_GATEWAY_MODE || legacyMode;
  if (mode) policy.mode = mode as RedactOptions['mode'];
  if (env.FLARE_REDACT_SECRET) policy.transformSecret = env.FLARE_REDACT_SECRET;
  if (Object.keys(policy).length) raw.policy = policy;

  const limits = {
    maxBodyBytes: positiveInteger(env.FLARE_GATEWAY_MAX_BODY_BYTES, 'FLARE_GATEWAY_MAX_BODY_BYTES'),
    maxResponseBytes: positiveInteger(env.FLARE_GATEWAY_MAX_RESPONSE_BYTES, 'FLARE_GATEWAY_MAX_RESPONSE_BYTES'),
    requestTimeoutMs: positiveInteger(env.FLARE_GATEWAY_TIMEOUT_MS, 'FLARE_GATEWAY_TIMEOUT_MS'),
  };
  if (Object.values(limits).some((value) => value !== undefined)) raw.limits = defined(limits);
  const sessions = {
    ttlMs: positiveInteger(env.FLARE_GATEWAY_SESSION_TTL_MS, 'FLARE_GATEWAY_SESSION_TTL_MS'),
    max: positiveInteger(env.FLARE_GATEWAY_SESSION_MAX, 'FLARE_GATEWAY_SESSION_MAX'),
    maxEntries: positiveInteger(env.FLARE_GATEWAY_SESSION_MAX_ENTRIES, 'FLARE_GATEWAY_SESSION_MAX_ENTRIES'),
  };
  if (Object.values(sessions).some((value) => value !== undefined)) raw.sessions = defined(sessions);
  if (env.FLARE_GATEWAY_LOG) raw.log = env.FLARE_GATEWAY_LOG as GatewayConfig['log'];
  if (env.FLARE_GATEWAY_METRICS === 'false') raw.metrics = false;
  if (env.FLARE_GATEWAY_AUDIT_FINDINGS === 'false') raw.auditFindings = false;
  const placeholders: Partial<GatewayConfig['placeholders']> = {};
  if (env.FLARE_GATEWAY_STABLE_PLACEHOLDERS === 'false') placeholders.stable = false;
  if (env.FLARE_GATEWAY_PLACEHOLDER_KEY) placeholders.key = env.FLARE_GATEWAY_PLACEHOLDER_KEY;
  if (Object.keys(placeholders).length) raw.placeholders = placeholders;
  return raw;
}

function mergeRaw(base: RawConfig, override: RawConfig): RawConfig {
  return {
    ...base,
    ...override,
    listen: { ...base.listen, ...override.listen },
    policy: { ...base.policy, ...override.policy },
    sessions: { ...base.sessions, ...override.sessions },
    placeholders: { ...base.placeholders, ...override.placeholders },
    agentFlow: {
      ...base.agentFlow,
      ...override.agentFlow,
      limits: { ...base.agentFlow?.limits, ...override.agentFlow?.limits },
    },
    limits: { ...base.limits, ...override.limits },
    routes: override.routes ?? base.routes,
    upstream: override.upstream ?? base.upstream,
  };
}

/**
 * Build a validated configuration from any number of partial layers, later
 * layers winning. Throws {@link GatewayConfigError} with a message that names
 * the offending field — a proxy that starts with a subtly wrong upstream is
 * worse than one that refuses to start.
 */
export function resolveConfig(...layers: Array<RawConfig | undefined>): GatewayConfig {
  const raw = layers.filter((layer): layer is RawConfig => Boolean(layer)).reduce(mergeRaw, {});

  const rawRoutes = raw.routes?.length
    ? raw.routes
    : raw.upstream
      ? [{ prefix: '/', upstream: raw.upstream }]
      : [];
  const routes = rawRoutes.map(normaliseRoute);
  // A route's policy is layered over the gateway-wide one, so check each route
  // with the layers merged: a route may pick `hash` and rely on the global key.
  const policies: Array<[string, RedactOptions]> = [['policy', raw.policy ?? {}]];
  for (const route of rawRoutes) {
    if (route.policy) policies.push([`route ${JSON.stringify(route.prefix)} policy`, { ...raw.policy, ...route.policy }]);
  }
  for (const [where, policy] of policies) {
    const problem = policyProblem(policy);
    if (problem) throw new GatewayConfigError(`${where}: ${problem}`);
  }

  const seen = new Set<string>();
  for (const route of routes) {
    if (seen.has(route.prefix)) throw new GatewayConfigError(`duplicate route prefix ${JSON.stringify(route.prefix)}`);
    seen.add(route.prefix);
  }
  // Longest prefix first, so `/openai/v1` wins over `/openai`.
  routes.sort((a, b) => b.prefix.length - a.prefix.length);

  const log = raw.log ?? DEFAULTS.log;
  if (log !== 'silent' && log !== 'info' && log !== 'debug') {
    throw new GatewayConfigError(`log must be silent, info or debug, received ${JSON.stringify(log)}`);
  }

  const port = raw.listen?.port ?? DEFAULTS.listen.port;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new GatewayConfigError(`listen.port must be between 0 and 65535, received ${JSON.stringify(port)}`);
  }

  const flowTtlMs = raw.agentFlow?.ttlMs ?? DEFAULTS.agentFlow.ttlMs;
  const maxFlows = raw.agentFlow?.max ?? DEFAULTS.agentFlow.max;
  const flowEnabled = raw.agentFlow?.enabled ?? DEFAULTS.agentFlow.enabled;
  if (typeof flowEnabled !== 'boolean') {
    throw new GatewayConfigError(`agentFlow.enabled must be a boolean, received ${JSON.stringify(flowEnabled)}`);
  }
  if (!Number.isSafeInteger(flowTtlMs) || flowTtlMs <= 0) {
    throw new GatewayConfigError(`agentFlow.ttlMs must be a positive integer, received ${JSON.stringify(flowTtlMs)}`);
  }
  if (!Number.isSafeInteger(maxFlows) || maxFlows <= 0 || maxFlows > 1_000_000) {
    throw new GatewayConfigError(`agentFlow.max must be an integer from 1 to 1,000,000, received ${JSON.stringify(maxFlows)}`);
  }
  const agentFlow: GatewayConfig['agentFlow'] = {
    enabled: flowEnabled,
    sinks: raw.agentFlow?.sinks ?? DEFAULTS.agentFlow.sinks,
    limits: raw.agentFlow?.limits ?? DEFAULTS.agentFlow.limits,
    ttlMs: flowTtlMs,
    max: maxFlows,
  };
  if (agentFlow.enabled) {
    try {
      // Validate the complete runtime-owned policy at startup rather than on the
      // first request. No data is protected and no placeholder is minted here.
      createAgentFlow({ policy: raw.policy ?? DEFAULTS.policy, sinks: agentFlow.sinks, limits: agentFlow.limits });
    } catch (error) {
      throw new GatewayConfigError(`agentFlow: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return {
    listen: { host: raw.listen?.host ?? DEFAULTS.listen.host, port },
    ...(raw.token ? { token: raw.token } : {}),
    policy: raw.policy ?? DEFAULTS.policy,
    routes,
    sessions: {
      ttlMs: boundedInteger(raw.sessions?.ttlMs ?? DEFAULTS.sessions.ttlMs, 'sessions.ttlMs', MAX_TIMER_MS),
      max: boundedInteger(raw.sessions?.max ?? DEFAULTS.sessions.max, 'sessions.max', 1_000_000),
      maxEntries: boundedInteger(raw.sessions?.maxEntries ?? DEFAULTS.sessions.maxEntries, 'sessions.maxEntries', 10_000_000),
    },
    agentFlow,
    limits: {
      maxBodyBytes: boundedInteger(raw.limits?.maxBodyBytes ?? DEFAULTS.limits.maxBodyBytes, 'limits.maxBodyBytes', MAX_BUFFER_BYTES),
      maxResponseBytes: boundedInteger(
        raw.limits?.maxResponseBytes ?? DEFAULTS.limits.maxResponseBytes,
        'limits.maxResponseBytes',
        MAX_BUFFER_BYTES,
      ),
      requestTimeoutMs: boundedInteger(
        raw.limits?.requestTimeoutMs ?? DEFAULTS.limits.requestTimeoutMs,
        'limits.requestTimeoutMs',
        MAX_TIMER_MS,
      ),
    },
    auditFindings: raw.auditFindings ?? DEFAULTS.auditFindings,
    metrics: raw.metrics ?? DEFAULTS.metrics,
    log,
    placeholders: resolvePlaceholders(raw.placeholders),
  };
}

/** The route claiming `pathname`, or undefined when the gateway is API-only. */
export function matchRoute(routes: RouteConfig[], pathname: string): RouteConfig | undefined {
  return routes.find((route) => {
    if (route.prefix === '/') return true;
    return pathname === route.prefix || pathname.startsWith(`${route.prefix}/`);
  });
}

/** The upstream URL a request is forwarded to. */
export function upstreamUrl(route: RouteConfig, pathname: string, search: string): string {
  const remainder = route.stripPrefix && route.prefix !== '/' ? pathname.slice(route.prefix.length) : pathname;
  const path = remainder.startsWith('/') ? remainder : `/${remainder}`;
  return `${route.upstream}${path}${search}`;
}

function resolvePlaceholders(raw: RawConfig['placeholders']): GatewayConfig['placeholders'] {
  const stable = raw?.stable ?? DEFAULTS.placeholders.stable;
  if (typeof stable !== 'boolean') throw new GatewayConfigError('placeholders.stable must be true or false');
  const key = raw?.key;
  if (key !== undefined && (typeof key !== 'string' || key.length < 16)) {
    throw new GatewayConfigError('placeholders.key must be a string of at least 16 characters');
  }
  return key === undefined ? { stable } : { stable, key };
}
