import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSession, createVault, restore, redact, pseudonymize } from '../dist/index.js';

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

test('a stored value is hidden where no detector would see it', () => {
  const vault = createVault();
  assert.equal(vault.redact('I set it to hunter2xyz'), 'I set it to hunter2xyz');
  const first = vault.redact('my password: hunter2xyz');
  const [[token]] = vault.entries();
  assert.equal(first, `my password: ${token}`);
  const again = vault.redact({ note: ['I set it to hunter2xyz.', first], map: new Map([['a', 'hunter2xyz']]) });
  assert.deepEqual(again.note, [`I set it to ${token}.`, first]);
  assert.equal(again.map.get('a'), token);
  assert.equal(vault.restore(again).note[0], 'I set it to hunter2xyz.');
});

test('known values: word edges, escapes and length limits', () => {
  const vault = createVault({ only: ['email'] });
  vault.redact([{ password: 'hunter2xyz' }, { password: 'a'.repeat(8192) }, { password: 'b'.repeat(8193) }]);
  for (const text of ['hunter2xyza', 'Zhunter2xyz', 'hunter2xyz_', '9hunter2xyz', 'b'.repeat(8193)]) {
    assert.equal(vault.redact(text), text);
  }
  // Many languages write a value and their own words together.
  for (const text of ['hunter2xyz\ub85c', '\u8bbe\u4e3ahunter2xyz\u4e86', '\u{20000}hunter2xyz', 'hunter2xyz\u00e9', '\u{1f511}hunter2xyz\u{1f511}', '/hunter2xyz/', 'done:\\nhunter2xyz', 'a'.repeat(8192)]) {
    assert.notEqual(vault.redact(text), text);
    assert.equal(vault.restore(vault.redact(text)), text);
  }
});

test('known values: a failed redact leaves nothing behind', () => {
  const vault = createVault({ maxEntries: 2 });
  vault.redact({ password: 'hunter2xyz' });
  assert.throws(() => vault.redact([{ password: 'first-secret' }, { password: 'second-secret' }]));
  assert.equal(vault.redact('first-secret'), 'first-secret');
  vault.redact({ password: 'third-secret' });
  assert.equal(vault.restore(vault.redact('hunter2xyz third-secret second-secret')), 'hunter2xyz third-secret second-secret');
  assert.equal(vault.redact('first-secret second-secret'), 'first-secret second-secret');
});

test('known values: custom placeholders are stepped over, short ones too', () => {
  const vault = createVault({ only: ['email'], placeholder: (id, n) => `<${n}>` });
  const red = vault.redact([{ password: 'hunter2xyz' }, { password: 'hunter2xyz-1' }, 'hunter2xyz-1 <1> hunter2xyz']);
  assert.deepEqual(red, [{ password: '<1>' }, { password: '<2>' }, '<2> <1> <1>']);
});

test('a value captured around a placeholder is stored without it', () => {
  const vault = createVault({ enable: ['pii'] });
  const text = 'My token: +49 151 23456789! Call it.';
  const once = vault.redact(text);
  const twice = vault.redact(once);
  assert.notEqual(twice, once);
  assert.equal(vault.restore(twice), text);
  assert.equal(vault.redact(twice), twice);
  const json = '{"token":"+49 151 23456789\\n!"}';
  assert.equal(vault.restore(vault.redact(vault.redact(json))), json);
});

test('known values: a password that is a word of the API does not break the request', () => {
  const session = createSession();
  const messages = [
    { role: 'user', content: 'my password: assistant' },
    { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', function: { name: 'f', arguments: '{}' } }] },
    { role: 'user', content: 'is it still assistant?' },
  ];
  const sent = session.redactMessages(messages);
  assert.deepEqual(sent.map((m) => m.role), ['user', 'assistant', 'user']);
  assert.deepEqual(sent[1], messages[1]);
  assert.ok(!sent[2].content.includes('assistant'));
  const map = session.redact(new Map([['role', 'assistant'], ['note', 'assistant']]));
  assert.equal(map.get('role'), 'assistant');
  assert.notEqual(map.get('note'), 'assistant');
});

test('known values: JSON text stays JSON when a number looks like a password', () => {
  const vault = createVault();
  const text = '{"password":"48291377","total":48291377,"api_key":"ab\\"cd\\\\efgh-12345"}';
  const redacted = vault.redact(text);
  assert.equal(JSON.parse(redacted).total, 48291377);
  assert.equal(vault.restore(redacted), text);
});

test('known values: storing many starts of stored values stays fast', () => {
  const vault = createVault();
  const values = (from, to) => Array.from({ length: to - from }, (_, i) => ({ password: 'a!'.repeat(4 + from + i) }));
  const started = performance.now();
  vault.redact(values(1000, 2000));
  vault.redact(values(0, 1000));
  for (let n = 3; n > 0; n--) vault.redact({ password: `${'a!'.repeat(n)}-x` });
  assert.ok(performance.now() - started < 5_000);
  assert.equal(vault.restore(vault.redact('a!'.repeat(1500))), 'a!'.repeat(1500));
});

test('known values: the cost does not grow with the vault', () => {
  const vault = createVault({ only: ['email'] });
  vault.redact(Array.from({ length: 5000 }, (_, i) => ({ password: `customer-${String(i).padStart(6, '0')}` })));
  vault.redact([{ password: `${'-'.repeat(4000)}x${'-'.repeat(4000)}` }]);
  const text = 'customer-x99999 and customer-004999, '.repeat(20_000) + '-'.repeat(200_000);
  const started = performance.now();
  const redacted = vault.redact(text);
  assert.ok(performance.now() - started < 10_000);
  assert.ok(!redacted.includes('customer-004999'));
});
