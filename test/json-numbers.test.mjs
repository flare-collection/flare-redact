// A mask is not a JSON number: where one replaces a number in JSON text it needs
// quotes, or the log line stops being JSON (SPEC §7).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVault, redact, scan } from '../dist/index.js';

const pan = '4111111111111111';

test('a masked number in JSON text becomes a string, so the text still parses', () => {
  assert.deepEqual(JSON.parse(redact(`{"pan":${pan},"n":2}`)), { pan: '**** **** **** 1111', n: 2 });
  assert.deepEqual(JSON.parse(redact('{"user":{"password":12345678}}')), { user: { password: '***' } });
  assert.deepEqual(JSON.parse(redact(`[${pan}, [1, ${pan}]]`)), ['**** **** **** 1111', [1, '**** **** **** 1111']]);
  assert.equal(redact(`{ "pan" : -${pan}.50 }`), '{ "pan" : "-**** **** **** 1111.50" }');
});

test('each line of a JSON log keeps parsing', () => {
  const lines = redact(`{"pan":${pan}}\n{"token":99887766,"ok":true}\n`).trim().split('\n');
  assert.deepEqual(lines.map((line) => JSON.parse(line)), [{ pan: '**** **** **** 1111' }, { token: '***', ok: true }]);
});

test('JSON inside a JSON string gets escaped quotes', () => {
  const out = redact(JSON.stringify({ body: `{"pan":${pan},"password":12345678}` }));
  assert.deepEqual(JSON.parse(JSON.parse(out).body), { pan: '**** **** **** 1111', password: '***' });
});

test('the finding ends with the number, not with the brackets after it', () => {
  const text = '{"a":[{"password":12345678}]}';
  const [finding] = scan(text, { includeValues: true });
  assert.equal(finding.value, 'password":12345678');
  assert.equal(text.slice(finding.start, finding.end), finding.value);
});

test('null and booleans under a secret name keep their value and brackets', () => {
  for (const text of ['{"token":null}', '{"a":{"password":true}}', '[{"secret":false}]', '{"token":[null]}']) {
    assert.equal(redact(text), text);
  }
});

test('a surrogate that is a number stays a number', () => {
  const out = JSON.parse(redact('{"password":12345678}', { mode: 'surrogate', transformSecret: 'k'.repeat(32) }));
  assert.equal(typeof out.password, 'number');
});

test('prose, assignments and cut-off lines get no quotes', () => {
  assert.equal(redact(`cards [${pan}], ${pan}, done`), 'cards [**** **** **** 1111], **** **** **** 1111, done');
  assert.equal(redact('password=12345678}'), 'password=***');
  assert.equal(redact(`{"pan":${pan}`), '{"pan":**** **** **** 1111');
});

test('a custom mask is quoted too', () => {
  assert.equal(redact(`{"pan":${pan}}`, { mask: '[HIDDEN]' }), '{"pan":"[HIDDEN]"}');
  assert.equal(redact(`{"pan":${pan}}`, { mask: () => '' }), '{"pan":""}');
});

test('a vault leaves the number bare, so the text restores exactly', () => {
  const vault = createVault({ placeholderStyle: 'readable' });
  const text = `{"pan":${pan},"password":12345678}`;
  const hidden = vault.redact(text);
  assert.equal(hidden, '{"pan":[CREDIT_CARD_1],"password":[GENERIC_ASSIGNMENT_1]}');
  assert.equal(vault.restore(hidden), text);
});

test('random JSON stays JSON, and long hostile text stays fast', () => {
  let seed = 11;
  const random = (n) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
  const keys = ['password', 'pan', 'app_key', 'id', 'token', 'note'];
  const leaves = [Number(pan), -Number(pan), 12345678, 0.5, 1e21, true, null, 'x', `hi ${pan}`, `{"pan":${pan}}`];
  const value = (depth) => {
    if (depth === 0 || random(7) < 3) return leaves[random(leaves.length)];
    if (random(7) < 3) return Array.from({ length: random(4) }, () => value(depth - 1));
    return Object.fromEntries(Array.from({ length: 1 + random(3) }, () => [keys[random(keys.length)], value(depth - 1)]));
  };
  let changed = 0;
  for (let i = 0; i < 3000; i++) {
    const text = JSON.stringify([value(3)], null, random(5) ? 0 : 1);
    const out = redact(text);
    if (out !== text) changed++;
    assert.doesNotThrow(() => JSON.parse(out), text);
  }
  assert.ok(changed > 1000, `only ${changed} texts held a secret`);
  const started = performance.now();
  for (const unit of [`${pan}-`, `${pan},`, '"token":[[[[1234', '"password":1234]]]]]]']) redact(`[${unit.repeat(8000)}`);
  assert.ok(performance.now() - started < 5000);
});
