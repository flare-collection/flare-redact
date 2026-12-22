// flare-redact/otel: span and log record processors that redact before export.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RedactingSpanProcessor, RedactingLogRecordProcessor, redactSpan, redactLogRecord } from '../dist/otel.js';

// Built at runtime so the source never holds a whole key (push protection reads it).
const stripeKey = 'sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc';
const email = 'ada@example.com';

/** Shaped like the SDK's Span: fields behind getters, methods on the prototype. */
class FakeSpan {
  constructor() {
    this._attributes = {
      'gen_ai.system': 'openai',
      'gen_ai.usage.input_tokens': 12,
      'gen_ai.prompt': `mail ${email} the key ${stripeKey}`,
      'http.request.header.authorization': ['Bearer abc.def.ghi'],
      'db.password': 'hunter2',
      'http.response.status_code': 200,
      'http.route': '/users/:id',
      note: `cc ${email}`,
    };
    this._spanContext = { traceId: '4bf92f3577b34da6a3ce929d0e0e4736', spanId: '00f067aa0ba902b7', traceFlags: 1 };
    this.name = `GET /users/:id`;
    this.kind = 2;
    this.startTime = [1763100000, 0];
    this.endTime = [1763100001, 5];
    this.resource = { attributes: { 'service.name': 'api' } };
    this.events = [
      { name: 'exception', time: [1763100000, 9], attributes: { 'exception.type': 'Error', 'exception.message': `no user ${email}`, 'exception.stacktrace': 'Error: x\n    at handle (/srv/app/x.js:1:1)' } },
      { name: 'marker', time: [1763100000, 10] },
    ];
    this.links = [{ context: { traceId: 'a'.repeat(32), spanId: 'b'.repeat(16), traceFlags: 1 }, attributes: { from: email } }];
    this.status = { code: 2, message: `failed with ${stripeKey}` };
  }
  get attributes() { return this._attributes; }
  get duration() { return [this.endTime[0] - this.startTime[0], this.endTime[1] - this.startTime[1]]; }
  spanContext() { return this._spanContext; }
}

const deepFreeze = (value) => {
  if (value && typeof value === 'object') {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
};

/** A processor that records what reaches it. */
const recorder = () => {
  const seen = { start: [], ending: [], end: [], emit: [], flush: 0, shutdown: 0 };
  return {
    seen,
    onStart: (span, ctx) => seen.start.push([span, ctx]),
    onEnding: (span) => seen.ending.push(span),
    onEnd: (span) => seen.end.push(span),
    onEmit: (record, ctx) => seen.emit.push([record, ctx]),
    forceFlush: async () => { seen.flush++; },
    shutdown: async () => { seen.shutdown++; },
  };
};

test('a span reaches the next processor with attributes, events, links and status redacted', () => {
  const next = recorder();
  const processor = new RedactingSpanProcessor(next);
  const span = new FakeSpan();
  processor.onEnd(span);
  const [out] = next.seen.end;
  const text = JSON.stringify({ a: out.attributes, e: out.events, l: out.links, s: out.status });
  for (const secret of [stripeKey, email, 'hunter2', 'abc.def.ghi']) assert.ok(!text.includes(secret), secret);

  assert.equal(out.attributes['db.password'], '***');
  assert.deepEqual(out.attributes['http.request.header.authorization'], ['***']);
  assert.equal(out.attributes['gen_ai.system'], 'openai');
  assert.equal(out.attributes['gen_ai.usage.input_tokens'], 12);
  assert.equal(out.attributes['http.response.status_code'], 200);
  assert.equal(out.attributes['http.route'], '/users/:id');
  assert.equal(out.events[0].attributes['exception.type'], 'Error');
  assert.equal(out.events[0].attributes['exception.stacktrace'], span.events[0].attributes['exception.stacktrace']);
  assert.equal(out.events[1], span.events[1], 'an event with no attributes is passed as is');
  assert.deepEqual(out.events.map((e) => e.time), span.events.map((e) => e.time));
  assert.equal(out.links[0].context, span.links[0].context);
  assert.equal(out.status.code, 2);
  assert.match(out.status.message, /^failed with sk_live_\*+$/);
});

test('the copy keeps the name, ids, getters and methods, and the original is untouched', () => {
  const next = recorder();
  const span = new FakeSpan();
  const before = JSON.stringify({ a: span.attributes, e: span.events, l: span.links, s: span.status });
  new RedactingSpanProcessor(next).onEnd(span);
  const [out] = next.seen.end;
  assert.notEqual(out, span);
  assert.ok(out instanceof FakeSpan);
  assert.equal(out.name, span.name);
  assert.equal(out.kind, 2);
  assert.deepEqual(out.spanContext(), span.spanContext());
  assert.deepEqual(out.duration, [1, 5]);
  assert.equal(out.resource, span.resource);
  assert.deepEqual(out.endTime, span.endTime);
  assert.equal(JSON.stringify({ a: span.attributes, e: span.events, l: span.links, s: span.status }), before);
});

test('a frozen span is copied, never written to', () => {
  const next = recorder();
  const span = deepFreeze(new FakeSpan());
  assert.doesNotThrow(() => new RedactingSpanProcessor(next).onEnd(span));
  const [out] = next.seen.end;
  assert.equal(out.attributes['db.password'], '***');
  assert.equal(span.attributes['db.password'], 'hunter2');
  assert.deepEqual(out.spanContext(), span.spanContext());
});

test('attributeKeys limits redaction to the keys it names', () => {
  const next = recorder();
  new RedactingSpanProcessor(next, { attributeKeys: ['gen_ai.*', /authorization$/] }).onEnd(new FakeSpan());
  const [out] = next.seen.end;
  assert.match(out.attributes['gen_ai.prompt'], /^mail a\*\*\*@\*\*\* the key sk_live_\*+$/);
  assert.deepEqual(out.attributes['http.request.header.authorization'], ['***']);
  assert.equal(out.attributes['db.password'], 'hunter2', 'not selected, so passed through');
  assert.equal(out.attributes.note, `cc ${email}`);
  assert.equal(out.links[0].attributes.from, email);
  assert.doesNotMatch(out.status.message, /4eC39/, 'the status message is always redacted');
});

test('the usual options apply: preset, allow, redactKeys, paths', () => {
  const allowed = redactSpan(new FakeSpan(), { allow: [email] });
  assert.equal(allowed.attributes.note, `cc ${email}`);
  const keyed = redactSpan(new FakeSpan(), { redactKeys: ['http.route'] });
  assert.equal(keyed.attributes['http.route'], '***');
  // A dotted attribute key is one key, so a path names it in brackets.
  const removed = redactSpan(new FakeSpan(), { paths: ['["gen_ai.prompt"]'], remove: true });
  assert.equal(Object.prototype.hasOwnProperty.call(removed.attributes, 'gen_ai.prompt'), false);
  assert.equal(removed.attributes['gen_ai.system'], 'openai');
  const strict = redactSpan(new FakeSpan(), { preset: 'strict' });
  assert.ok(!JSON.stringify(strict.attributes).includes(email));
});

test('the span processor forwards the rest of the lifecycle', async () => {
  const next = recorder();
  const processor = new RedactingSpanProcessor(next);
  const live = { name: 'live', attributes: { password: 'hunter2' } };
  processor.onStart(live, 'ctx');
  processor.onEnding(live);
  assert.equal(next.seen.start[0][0], live, 'a live span is passed through unchanged');
  assert.equal(next.seen.start[0][1], 'ctx');
  assert.equal(next.seen.ending[0], live);
  await processor.forceFlush();
  await processor.shutdown();
  assert.equal(next.seen.flush, 1);
  assert.equal(next.seen.shutdown, 1);
  const { onEnding: _unused, ...old } = recorder();
  assert.doesNotThrow(() => new RedactingSpanProcessor(old).onEnding(live), 'a processor without onEnding');
});

test('a log record has its body and attributes redacted; the record itself is untouched', () => {
  const next = recorder();
  class FakeRecord {
    constructor(body, attributes) { this._body = body; this.attributes = attributes; this.severityText = 'INFO'; this.hrTime = [1, 2]; }
    get body() { return this._body; }
    set body(value) { throw new Error('the original record was written to'); }
  }
  const record = new FakeRecord(`login ${email} with ${stripeKey}`, { 'user.password': 'hunter2', 'http.route': '/login', count: 3 });
  const processor = new RedactingLogRecordProcessor(next);
  processor.onEmit(record, 'ctx');
  const [[out, ctx]] = next.seen.emit;
  assert.equal(ctx, 'ctx');
  assert.ok(out instanceof FakeRecord);
  assert.match(out.body, /^login a\*\*\*@\*\*\* with sk_live_\*+$/);
  assert.deepEqual(out.attributes, { 'user.password': '***', 'http.route': '/login', count: 3 });
  assert.equal(out.severityText, 'INFO');
  assert.deepEqual(out.hrTime, [1, 2]);
  assert.equal(record.body, `login ${email} with ${stripeKey}`);
  assert.equal(record.attributes['user.password'], 'hunter2');
});

test('a structured log body is redacted by key and value; bytes and numbers pass through', () => {
  const map = redactLogRecord({ body: { role: 'user', content: `hi ${email}`, api_key: 'hunter2', n: 4 } });
  assert.deepEqual(map.body, { role: 'user', content: 'hi a***@***', api_key: '***', n: 4 });
  const bytes = new Uint8Array([1, 2, 3]);
  assert.equal(redactLogRecord({ body: bytes }).body, bytes);
  assert.equal(redactLogRecord({ body: 42 }).body, 42);
  assert.equal(redactLogRecord({}).body, undefined);
});

test('the log processor forwards enabled, forceFlush and shutdown', async () => {
  const next = recorder();
  const open = new RedactingLogRecordProcessor(next);
  assert.equal(open.enabled({ severityNumber: 1 }), true, 'no filter on the wrapped processor');
  const filtered = new RedactingLogRecordProcessor({ ...next, enabled: (o) => o.severityNumber >= 9 });
  assert.equal(filtered.enabled({ severityNumber: 5 }), false);
  assert.equal(filtered.enabled({ severityNumber: 13 }), true);
  await open.forceFlush();
  await open.shutdown();
  assert.equal(next.seen.flush, 1);
  assert.equal(next.seen.shutdown, 1);
});
