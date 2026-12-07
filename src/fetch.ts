import { redact, type RedactOptions } from './index.js';

export interface FetchGuardOptions extends RedactOptions {
  /**
   * Only redact the body of requests sent to these hosts (exact host, a parent
   * domain like `"segment.io"`, or a RegExp). With none set, nothing is
   * redacted — you opt in the sinks you don't want PII flowing to.
   */
  hosts?: Array<string | RegExp>;
}

type FetchFn = (input: unknown, init?: { body?: unknown; [k: string]: unknown }) => Promise<unknown>;

function hostOf(input: unknown): string {
  try {
    const url = typeof input === 'string' ? input : ((input as { url?: string })?.url ?? String(input));
    return new URL(url, 'http://localhost').host;
  } catch {
    return '';
  }
}

function makeHostMatch(hosts?: Array<string | RegExp>): (host: string) => boolean {
  if (!hosts?.length) return () => false;
  return (host) =>
    !!host &&
    hosts.some((h) => {
      if (!(h instanceof RegExp)) return host === h || host.endsWith('.' + h);
      // A /g or /y pattern keeps lastIndex between calls; start each test fresh.
      h.lastIndex = 0;
      return h.test(host);
    });
}

function isFormBody(body: unknown): boolean {
  return (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams)
    || (typeof FormData !== 'undefined' && body instanceof FormData);
}

function redactBody(body: string, opts: RedactOptions): string {
  try {
    return JSON.stringify(redact(JSON.parse(body), opts));
  } catch {
    return redact(body, opts);
  }
}

/**
 * Wrap `fetch` so secrets and PII are stripped from a request body before it
 * leaves for a host you name — analytics, telemetry, a webhook, a log sink.
 * Requests to every other host pass through untouched. A string (JSON or
 * text), URLSearchParams or FormData body is redacted; a Blob, ArrayBuffer or
 * stream body is sent as it is.
 *
 *   const fetch = wrapFetch(globalThis.fetch, { hosts: ['api.segment.io'] });
 */
export function wrapFetch(fetchImpl: FetchFn, opts: FetchGuardOptions = {}): FetchFn {
  const match = makeHostMatch(opts.hosts);
  return (input, init) => {
    const body = init?.body;
    if (init && match(hostOf(input))) {
      if (typeof body === 'string') return fetchImpl(input, { ...init, body: redactBody(body, opts) });
      // A form body is rebuilt with its decoded values masked; a file in it is kept.
      if (isFormBody(body)) return fetchImpl(input, { ...init, body: redact(body, opts) });
    }
    return fetchImpl(input, init);
  };
}
