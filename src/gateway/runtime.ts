/**
 * Gateway runtime services: sessions, agent flows, metrics and the audit log.
 *
 * Together they answer the question a security team will ask on day two —
 * *what did this thing actually remove?* — without ever writing a secret to
 * disk. The audit log carries counts and detector ids; it never carries a value,
 * a body, or a placeholder mapping.
 */

import type { AgentFlow } from '../agent.js';
import { createSession, type Session, type SessionOptions } from '../index.js';

export interface SessionRecord {
  id: string;
  session: Session;
  expiresAt: number;
}

export interface SessionStoreOptions {
  ttlMs: number;
  max: number;
  /** Injectable for tests. */
  now?: () => number;
}

/**
 * In-memory, TTL-bounded session store.
 *
 * Sessions hold placeholder→original mappings, which are exactly as sensitive as
 * the data they protect. They therefore live in memory only, expire, and are
 * capped: an unbounded map of secrets is a memory leak with a disclosure
 * attached. Because they are per-process, a replicated gateway needs sticky
 * routing for session traffic — the stateless `/v1/redact` path does not.
 */
export class SessionStore {
  private readonly records = new Map<string, SessionRecord>();
  private readonly ttlMs: number;
  private readonly max: number;
  private readonly now: () => number;

  constructor(options: SessionStoreOptions) {
    this.ttlMs = options.ttlMs;
    this.max = options.max;
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.records.size;
  }

  create(options: SessionOptions): SessionRecord {
    this.sweep();
    if (this.records.size >= this.max) {
      const oldest = this.records.keys().next();
      if (!oldest.done) this.records.delete(oldest.value);
    }
    const id = globalThis.crypto.randomUUID();
    const record: SessionRecord = {
      id,
      session: createSession(options),
      expiresAt: this.now() + this.ttlMs,
    };
    this.records.set(id, record);
    return record;
  }

  /** Fetch and renew a session, or undefined when it is unknown or expired. */
  get(id: string): SessionRecord | undefined {
    const record = this.records.get(id);
    if (!record) return undefined;
    if (record.expiresAt <= this.now()) {
      this.records.delete(id);
      return undefined;
    }
    record.expiresAt = this.now() + this.ttlMs;
    // Re-insert so Map iteration order stays least-recently-used first.
    this.records.delete(id);
    this.records.set(id, record);
    return record;
  }

  delete(id: string): boolean {
    return this.records.delete(id);
  }

  sweep(): number {
    const cutoff = this.now();
    let removed = 0;
    for (const [id, record] of this.records) {
      if (record.expiresAt > cutoff) break; // insertion order is expiry order
      this.records.delete(id);
      removed++;
    }
    return removed;
  }

  clear(): void {
    this.records.clear();
  }
}

export interface AgentFlowRecord {
  id: string;
  flow: AgentFlow;
  expiresAt: number;
}

export interface AgentFlowStoreOptions {
  ttlMs: number;
  max: number;
  create: () => AgentFlow;
  /** Injectable for tests. */
  now?: () => number;
}

/** In-memory, TTL-bounded FlareFlow store for the sidecar API. */
export class AgentFlowStore {
  private readonly records = new Map<string, AgentFlowRecord>();
  private readonly ttlMs: number;
  private readonly max: number;
  private readonly createFlow: () => AgentFlow;
  private readonly now: () => number;

  constructor(options: AgentFlowStoreOptions) {
    this.ttlMs = options.ttlMs;
    this.max = options.max;
    this.createFlow = options.create;
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.records.size;
  }

  create(): AgentFlowRecord {
    this.sweep();
    if (this.records.size >= this.max) {
      const oldest = this.records.keys().next();
      if (!oldest.done) this.records.delete(oldest.value);
    }
    const id = globalThis.crypto.randomUUID();
    const record = { id, flow: this.createFlow(), expiresAt: this.now() + this.ttlMs };
    this.records.set(id, record);
    return record;
  }

  get(id: string): AgentFlowRecord | undefined {
    const record = this.records.get(id);
    if (!record) return undefined;
    if (record.expiresAt <= this.now()) {
      this.records.delete(id);
      return undefined;
    }
    record.expiresAt = this.now() + this.ttlMs;
    // Re-insert so Map iteration order stays least-recently-used first.
    this.records.delete(id);
    this.records.set(id, record);
    return record;
  }

  delete(id: string): boolean {
    return this.records.delete(id);
  }

  sweep(): number {
    const cutoff = this.now();
    let removed = 0;
    for (const [id, record] of this.records) {
      if (record.expiresAt > cutoff) break;
      this.records.delete(id);
      removed++;
    }
    return removed;
  }

  clear(): void {
    this.records.clear();
  }
}

export interface MetricsSnapshot {
  requests: Map<string, number>;
  findings: Map<string, number>;
  bytesIn: number;
  bytesOut: number;
  errors: number;
  upstreamFailures: number;
}

/** Counters exposed at `/metrics` in Prometheus text format. */
export class Metrics {
  readonly requests = new Map<string, number>();
  readonly findings = new Map<string, number>();
  bytesIn = 0;
  bytesOut = 0;
  errors = 0;
  upstreamFailures = 0;

  private static bump(target: Map<string, number>, key: string, amount = 1): void {
    target.set(key, (target.get(key) ?? 0) + amount);
  }

  request(route: string, status: number): void {
    Metrics.bump(this.requests, `${route}\0${status}`);
  }

  finding(detector: string, count = 1): void {
    Metrics.bump(this.findings, detector, count);
  }

  render(sessions: number, flows = 0): string {
    const lines: string[] = [
      '# HELP flare_gateway_requests_total Requests handled, by route and status.',
      '# TYPE flare_gateway_requests_total counter',
    ];
    for (const [key, value] of this.requests) {
      const [route = '', status = ''] = key.split('\0');
      lines.push(`flare_gateway_requests_total{route="${escapeLabel(route)}",status="${status}"} ${value}`);
    }
    lines.push(
      '# HELP flare_gateway_findings_total Values redacted, by detector.',
      '# TYPE flare_gateway_findings_total counter',
    );
    for (const [detector, value] of this.findings) {
      lines.push(`flare_gateway_findings_total{detector="${escapeLabel(detector)}"} ${value}`);
    }
    lines.push(
      '# HELP flare_gateway_request_bytes_total Request body bytes received.',
      '# TYPE flare_gateway_request_bytes_total counter',
      `flare_gateway_request_bytes_total ${this.bytesIn}`,
      '# HELP flare_gateway_response_bytes_total Response body bytes returned.',
      '# TYPE flare_gateway_response_bytes_total counter',
      `flare_gateway_response_bytes_total ${this.bytesOut}`,
      '# HELP flare_gateway_errors_total Requests the gateway itself failed.',
      '# TYPE flare_gateway_errors_total counter',
      `flare_gateway_errors_total ${this.errors}`,
      '# HELP flare_gateway_upstream_failures_total Upstream requests that could not complete.',
      '# TYPE flare_gateway_upstream_failures_total counter',
      `flare_gateway_upstream_failures_total ${this.upstreamFailures}`,
      '# HELP flare_gateway_sessions Active reversible sessions.',
      '# TYPE flare_gateway_sessions gauge',
      `flare_gateway_sessions ${sessions}`,
      '# HELP flare_gateway_agent_flows Active capability-enforced agent flows.',
      '# TYPE flare_gateway_agent_flows gauge',
      `flare_gateway_agent_flows ${flows}`,
    );
    return lines.join('\n') + '\n';
  }
}

function escapeLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export type LogLevel = 'silent' | 'info' | 'debug';

export interface LogEvent {
  msg: string;
  [key: string]: unknown;
}

export interface Logger {
  info(event: LogEvent): void;
  debug(event: LogEvent): void;
  error(event: LogEvent): void;
}

/**
 * Structured JSON-lines logging. Bodies, headers and matched values never reach
 * this — the gateway logs what it removed, not what was removed.
 */
export function createLogger(level: LogLevel, write: (line: string) => void = (line) => process.stdout.write(line)): Logger {
  const emit = (severity: string, event: LogEvent): void => {
    write(JSON.stringify({ time: new Date().toISOString(), level: severity, name: 'flare-gateway', ...event }) + '\n');
  };
  const silent = level === 'silent';
  return {
    info: (event) => {
      if (!silent) emit('info', event);
    },
    debug: (event) => {
      if (level === 'debug') emit('debug', event);
    },
    error: (event) => {
      if (!silent) emit('error', event);
    },
  };
}
