import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVault, restore, redact, pseudonymize } from '../dist/index.js';

test('vault redact then restore is a round trip', () => {
  const v = createVault();
  const redacted = v.redact('email bob@corp.com and key AKIAIOSFODNN7EXAMPLE');
  assert.match(redacted, /\[FR_EMAIL_[0-9a-f]{24}\]/);
  assert.match(redacted, /\[FR_AWS_ACCESS_KEY_[0-9a-f]{24}\]/);
  assert.doesNotMatch(redacted, /bob@corp\.com/);
  assert.equal(v.restore(redacted), 'email bob@corp.com and key AKIAIOSFODNN7EXAMPLE');
});

test('vault is referentially consistent — same value, same placeholder', () => {
  const v = createVault();
  const out = v.redact('from bob@x.io to bob@x.io cc alice@x.io');
  const found = out.match(/\[FR_EMAIL_[0-9a-f]{24}\]/g);
  assert.equal(found[0], found[1]); // both bob@x.io → same token
  assert.notEqual(found[0], found[2]); // alice differs
});

test('vault works on objects and restores structure', () => {
  const v = createVault();
  const red = v.redact({ user: 'bob@x.io', password: 'hunter2', note: 'card 4242 4242 4242 4242' });
  assert.doesNotMatch(JSON.stringify(red), /bob@x\.io|hunter2/);
  const back = v.restore(red);
  assert.equal(back.user, 'bob@x.io');
  assert.equal(back.password, 'hunter2');
  assert.equal(back.note, 'card 4242 4242 4242 4242');
});

test('standalone restore() accepts a vault or a plain map', () => {
  const v = createVault();
  const red = v.redact('token ghp_' + 'a'.repeat(36));
  assert.equal(restore(red, v), 'token ghp_' + 'a'.repeat(36));
  const map = Object.fromEntries(v.entries());
  assert.equal(restore(red, map), 'token ghp_' + 'a'.repeat(36));
});

test('custom placeholder format', () => {
  const v = createVault({ placeholder: (id, n) => `<<${id}:${n}>>` });
  const red = v.redact('bob@x.io');
  assert.equal(red, '<<email:1>>');
  assert.equal(v.restore(red), 'bob@x.io');
});

test('pseudonym mode preserves shape and is deterministic', () => {
  const opts = { mode: 'pseudonym', transformSecret: 'dataset-transform-secret' };
  const a = redact('bob@corp.com', opts);
  assert.match(a, /^[a-z]+@[a-z]+\.[a-z]+$/); // still email-shaped
  assert.notEqual(a, 'bob@corp.com');
  assert.equal(a, redact('bob@corp.com', opts)); // deterministic
});

test('pseudonymize keeps the digit groups of a card', () => {
  const out = pseudonymize('4242 4242 4242 4242', 'dataset-transform-secret');
  assert.match(out, /^\d{4} \d{4} \d{4} \d{4}$/);
  assert.notEqual(out, '4242 4242 4242 4242');
});

test('restore with thousands of vault entries does not freeze the event loop', async () => {
  // One regex alternation of every placeholder took V8 over 30 s to compile
  // for 5000 entries, on the first restore() call.
  const { buildStreamRestore } = await import('../dist/index.js');
  const v = createVault();
  const emails = Array.from({ length: 5000 }, (_, i) => `user${i}@example.com`);
  const redacted = v.redact(emails.join(' '));
  assert.equal(v.size, 5000);
  let t = performance.now();
  assert.equal(v.restore('short answer'), 'short answer');
  assert.equal(v.restore(redacted), emails.join(' '));
  assert.ok(performance.now() - t < 1000, `restore took ${performance.now() - t} ms`);
  const [placeholder, original] = v.entries()[4999];
  const stream = buildStreamRestore(v.entries());
  t = performance.now();
  let out = '';
  for (let i = 0; i < 2000; i++) out += stream.push('tok [');
  out += stream.push(placeholder.slice(0, 7)) + stream.push(placeholder.slice(7) + ' end') + stream.flush();
  assert.ok(performance.now() - t < 1000, `stream restore took ${performance.now() - t} ms`);
  assert.equal(out, 'tok ['.repeat(2000) + original + ' end');
});

test('restore keeps longest-match semantics for custom and prefix-like placeholders', async () => {
  const { buildRestore, buildStreamRestore } = await import('../dist/index.js');
  const entries = [['<A>', 'one'], ['<A>>', 'two'], ['$&', 'dollar'], ['x', 'X'], ['xy', 'XY'], ['<A', 'partial']];
  const text = '<A>> <A> <A <<A>>> $&$1 xxy x';
  assert.equal(buildRestore(entries)(text), 'two one partial <two> dollar$1 XXY X');
  for (let size = 1; size <= 4; size++) {
    const stream = buildStreamRestore(entries);
    let out = '';
    for (let i = 0; i < text.length; i += size) out += stream.push(text.slice(i, i + size));
    assert.equal(out + stream.flush(), buildRestore(entries)(text), `chunk size ${size}`);
  }
  // A readable placeholder that is a prefix of another is not cut short.
  const readable = createVault({ placeholderStyle: 'readable' });
  const many = Array.from({ length: 12 }, (_, i) => `u${i}@corp.com`);
  const red = readable.redact(many.join(' '));
  assert.match(red, /\[EMAIL_1\] .*\[EMAIL_10\]/);
  assert.equal(readable.restore(red), many.join(' '));
  // A custom placeholder function with no brackets at all.
  const custom = createVault({ placeholder: (id, n) => `${id}#${n}` });
  const c = custom.redact('mail a@corp.com and b@corp.com');
  assert.equal(c, 'mail email#1 and email#2');
  assert.equal(custom.restore('email#2, email#1, email#3'), 'b@corp.com, a@corp.com, email#3');
});
