import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, redactAsync, scan, scanAsync, compilePolicy } from '../dist/index.js';

const gh = 'ghp_' + 'a'.repeat(36);

test('redactAsync passes a Promise, WeakMap and WeakSet through untouched', async () => {
  const promise = Promise.resolve(7);
  const weakMap = new WeakMap();
  const weakSet = new WeakSet();
  const out = await redactAsync({ promise, weakMap, weakSet, note: `token ${gh}` });
  assert.equal(out.promise, promise);
  assert.equal(await out.promise, 7);
  assert.equal(out.weakMap, weakMap);
  assert.equal(out.weakMap.has({}), false);
  assert.equal(out.weakSet, weakSet);
  assert.equal(out.note, 'token ghp_***');
});

test('redactAsync gives the same result as redact for the same graph', async () => {
  const shared = { email: 'bob@example.com' };
  const input = { a: shared, b: shared, list: [gh, new Map([['password', 'hunter22']])], err: new Error(`failed with ${gh}`) };
  input.self = input;
  const sync = redact(input);
  const async = await redactAsync(input);
  assert.deepEqual(async, sync);
  assert.equal(async.a, async.b, 'a shared reference stays shared');
  assert.equal(async.self, async, 'a cycle stays a cycle');
});

test('redactAsync asks the provider once for each distinct string', async () => {
  const seen = [];
  const semanticProvider = {
    async detect(text) {
      seen.push(text);
      const at = text.indexOf('Ada');
      return at < 0 ? [] : [{ detector: 'person', label: 'Person', start: at, end: at + 3, risk: 'high', confidence: 0.9 }];
    },
  };
  const out = await redactAsync({ a: 'hi Ada', b: 'hi Ada', c: 'plain' }, { semanticProvider });
  assert.deepEqual(seen.sort(), ['hi Ada', 'plain']);
  assert.notEqual(out.a, 'hi Ada');
  assert.equal(out.a, out.b);
  assert.equal(out.c, 'plain');
});

test('a getter is read once and its value masked, not lost or copied as a getter', async () => {
  let reads = 0;
  const input = { name: 'bob' };
  Object.defineProperty(input, 'password', { get: () => { reads++; return 'hunter22'; }, enumerable: true });
  Object.defineProperty(input, 'note', { get: () => `token ${gh}`, enumerable: true });
  const out = redact(input);
  assert.equal(reads, 1);
  assert.deepEqual(Object.getOwnPropertyDescriptor(out, 'password'), { value: '***', writable: true, enumerable: true, configurable: true });
  assert.equal(out.note, 'token ghp_***');
  assert.equal(JSON.stringify(out), '{"name":"bob","password":"***","note":"token ghp_***"}');
  assert.equal((await redactAsync(input)).password, '***');
  assert.deepEqual(scan(input).map((f) => [f.detector, f.path]), [['sensitive_key', 'password'], ['github_token', 'note']]);
  assert.deepEqual((await scanAsync(input)).map((f) => f.path), ['password', 'note']);
});

test('a getter that throws, or a setter alone, is left out', () => {
  const input = { ok: 'fine' };
  Object.defineProperty(input, 'broken', { get() { throw new Error('no'); }, enumerable: true });
  Object.defineProperty(input, 'writeOnly', { set() {}, enumerable: true });
  assert.deepEqual(redact(input), { ok: 'fine' });
  assert.deepEqual(scan(input), []);
});

test('Headers are rebuilt with sensitive names and values masked', async () => {
  const headers = new Headers({
    authorization: 'Bearer abcdefghijkl',
    cookie: 'sid=1',
    'x-api-key': 'k-123456',
    'x-note': 'mail bob@example.com',
    accept: 'application/json',
  });
  for (const out of [redact({ headers }).headers, (await redactAsync({ headers })).headers]) {
    assert.ok(out instanceof Headers);
    assert.deepEqual(Object.fromEntries(out), {
      accept: 'application/json',
      authorization: '***',
      cookie: '***',
      'x-api-key': '***',
      'x-note': 'mail b***@***',
    });
  }
  assert.equal(headers.get('authorization'), 'Bearer abcdefghijkl', 'the original is not touched');
  assert.deepEqual(
    scan({ headers }).map((f) => [f.detector, f.path]),
    [['sensitive_key', 'headers.authorization'], ['sensitive_key', 'headers.cookie'], ['sensitive_key', 'headers.x-api-key'], ['email', 'headers.x-note']],
  );
});

test('a Headers whose mask is not a valid header value stays a plain object', () => {
  const out = redact(new Headers({ authorization: 'Bearer abcdefghijkl' }), { mask: '隐藏' });
  assert.equal(out instanceof Headers, false);
  assert.deepEqual(out, { authorization: '隐藏' });
});

test('FormData is rebuilt with its strings masked and its files kept', () => {
  const form = new FormData();
  form.append('password', 'hunter22');
  form.append('upload', new Blob(['data']), 'a.txt');
  form.append('q', 'mail bob@example.com');
  const out = redact(form);
  assert.ok(out instanceof FormData);
  assert.equal(out.get('password'), '***');
  assert.equal(out.get('q'), 'mail b***@***');
  assert.equal(out.get('upload').name, 'a.txt');
});

test('a Request or Response becomes its method or status, url and masked headers', () => {
  const request = new Request('https://api.example.com/x?token=abcdefghijkl', { headers: { authorization: 'Bearer abcdefghijkl' } });
  const out = redact({ request }).request;
  assert.equal(out.method, 'GET');
  assert.equal(out.url, 'https://api.example.com/x?token=***');
  assert.equal(out.headers.get('authorization'), '***');
  const response = redact(new Response('body', { status: 201, headers: { 'set-cookie': 'sid=abc' } }));
  assert.equal(response.status, 201);
  assert.equal(response.headers.get('set-cookie'), '***');
});

test('built-ins that hold no readable data pass through as they are', async () => {
  const controller = new AbortController();
  const input = {
    ref: new WeakRef({}),
    registry: new FinalizationRegistry(() => {}),
    blob: new Blob(['x']),
    signal: controller.signal,
    stream: new ReadableStream(),
  };
  for (const out of [redact(input), await redactAsync(input)]) {
    for (const key of Object.keys(input)) assert.equal(out[key], input[key], key);
  }
  assert.deepEqual(scan(input), []);
});

test('scan honours the allowlist for a value a path rule matches, as redact does', () => {
  const input = { note: 'john@example.com', other: 'x' };
  const opts = { paths: ['note'], allow: ['john@example.com'] };
  assert.deepEqual(redact(input, opts), input);
  assert.deepEqual(scan(input, opts), []);
  assert.deepEqual(compilePolicy(opts).scan(input), []);
  assert.deepEqual(scan(input, { paths: ['note'] }).map((f) => f.detector), ['sensitive_path']);
});

test('URLSearchParams values are decoded before they are scanned, and keep their order', () => {
  const params = new URLSearchParams('email=a%40b.com&q=hi&password=hunter22&q=two');
  const out = redact(params);
  assert.ok(out instanceof URLSearchParams);
  assert.equal(out.toString(), 'email=a***%40***&q=hi&password=***&q=two');
  assert.equal(params.get('email'), 'a@b.com', 'the original is not touched');
  assert.deepEqual(scan(params).map((f) => [f.detector, f.path]), [['email', 'email'], ['sensitive_key', 'password']]);
});

test('a symbol, a RegExp or a function under a sensitive key is masked like the text it prints', async () => {
  const fn = function token() { return 'secret'; };
  const input = { password: Symbol('hunter22'), token: /hunter22/g, apiKey: fn, other: fn, sym: Symbol('x') };
  const out = redact(input);
  assert.equal(out.password, '***');
  assert.equal(out.token, '***');
  assert.equal(out.apiKey, '***');
  assert.equal(out.other, fn, 'a function under a plain key is kept');
  assert.equal(out.sym, input.sym);
  assert.equal((await redactAsync(input)).password, '***');
  assert.deepEqual(scan(input).map((f) => f.path), ['password', 'token', 'apiKey']);
});
