import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVault } from '../dist/index.js';

test('a placeholderKey makes placeholders the same across vaults', () => {
  const text = 'mail ada@example.com and bob@example.com';
  const a = createVault({ placeholderKey: 'key-one-0123456789' });
  const b = createVault({ placeholderKey: 'key-one-0123456789' });
  const c = createVault({ placeholderKey: new TextEncoder().encode('key-two-0123456789') });
  const ra = a.redact(text);
  assert.equal(b.redact(text), ra);
  assert.notEqual(c.redact(text), ra);
  assert.match(ra, /^mail \[FR_EMAIL_[0-9a-f]{24}\] and \[FR_EMAIL_[0-9a-f]{24}\]$/);
  assert.equal(a.restore(ra), text);
  // A vault restores only what it redacted, whatever the key.
  const d = createVault({ placeholderKey: 'key-one-0123456789' });
  assert.equal(d.restore(ra), ra);
  // Without a key, placeholders stay random.
  assert.notEqual(createVault().redact(text), createVault().redact(text));
});

test('placeholderKey is checked, and does not reach a custom placeholder function', () => {
  assert.throws(() => createVault({ placeholderKey: '' }), TypeError);
  assert.throws(() => createVault({ placeholderKey: new Uint8Array(0) }), TypeError);
  const calls = [];
  const v = createVault({ placeholderKey: 'k'.repeat(16), placeholder: (...args) => { calls.push(args); return `<${args[0]}_${args[1]}>`; } });
  assert.equal(v.redact('mail ada@example.com'), 'mail <email_1>');
  assert.deepEqual(calls, [['email', 1]]);
  assert.equal(createVault({ placeholderKey: 'k'.repeat(16), placeholderStyle: 'readable' }).redact('mail ada@example.com'), 'mail [EMAIL_1]');
});
