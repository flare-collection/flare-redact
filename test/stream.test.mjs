import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redactStream } from '../dist/stream.js';

function run(input) {
  return new Promise((resolve) => {
    const s = redactStream();
    const chunks = [];
    s.on('data', (c) => chunks.push(c.toString()));
    s.on('end', () => resolve(chunks.join('')));
    for (const line of input) s.write(line);
    s.end();
  });
}

test('redactStream masks secrets line by line', async () => {
  const out = await run(['user bob@x.io\n', 'token ghp_' + 'a'.repeat(36) + '\n']);
  assert.match(out, /user b\*\*\*@\*\*\*/);
  assert.match(out, /token ghp_\*\*\*/);
});

test('redactStream handles a secret split across chunks', async () => {
  const gh = 'ghp_' + 'a'.repeat(36);
  const out = await run(['token ' + gh.slice(0, 10), gh.slice(10) + '\n']);
  assert.match(out, /token ghp_\*\*\*/);
});

test('redactStream masks a multiline private key as one record', async () => {
  const out = await run([
    'before\n-----BEGIN RSA PRIVATE KEY-----\n',
    'MIIBOgIBAAJBAKj\n-----END RSA PRIVATE KEY-----\nafter\n',
  ]);
  assert.equal(out, 'before\n[REDACTED PRIVATE KEY]\nafter\n');
});

test('redactStream fails closed for an unterminated private key', async () => {
  const out = await run(['before\n-----BEGIN PRIVATE KEY-----\n', 'secret material']);
  assert.equal(out, 'before\n[REDACTED PRIVATE KEY]');
});

test('redactStream fails closed when an unterminated key arrives without a newline', async () => {
  const out = await run(['prefix -----BEGIN PRIVATE KEY-----secret material']);
  assert.equal(out, 'prefix [REDACTED PRIVATE KEY]');
});

test('redactStream keeps a multibyte character split across chunks', async () => {
  const bytes = Buffer.from('şifrə: hunter2go ü 密码\n', 'utf8');
  // Cut through the middle of every multibyte character in turn.
  for (let cut = 1; cut < bytes.length; cut++) {
    const out = await run([bytes.subarray(0, cut), bytes.subarray(cut)]);
    assert.equal(out, 'şifrə: *** ü 密码\n', `cut at byte ${cut}`);
  }
});

test('redactStream keeps a multibyte character cut at the very end', async () => {
  const bytes = Buffer.from('a ü', 'utf8');
  const out = await run([bytes.subarray(0, bytes.length - 1), bytes.subarray(bytes.length - 1)]);
  assert.equal(out, 'a ü');
});

test('redactStream fails closed when a line grows past the limit', async () => {
  const s = redactStream({ maxRecordLength: 16 });
  const failed = new Promise((resolve) => s.on('error', resolve));
  s.resume();
  s.write('x'.repeat(10));
  s.write('y'.repeat(10));
  const error = await failed;
  assert.match(String(error.message), /exceeds the configured limit of 16/);
});

test('redactStream masks a value on the line after its key, like redact()', async () => {
  const { redact } = await import('../dist/index.js');
  const inputs = [
    'password:\n  Hunter2Hunter2xyz\n',
    'before\npassword =\n\n  Hunter2Hunter2xyz\nafter bob@x.io\n',
    '"db_password":   \r\n  "Hunter2Hunter2xyz"\r\n',
    'Authorization:\n Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n',
    'Note:\nnothing secret here\n',
    'token:\nHunter2Hunter2xyz',
  ];
  for (const input of inputs) {
    const whole = await run([input]);
    assert.equal(whole, redact(input), JSON.stringify(input));
    const byChar = await run([...input]);
    assert.equal(byChar, redact(input), JSON.stringify(input));
  }
  assert.doesNotMatch(await run(['password:\n', '  Hunter2Hunter2xyz\n']), /Hunter2/);
});

test('redactStream holds only a few lines while it waits for a value', async () => {
  // A key line followed by many blank lines is let go, not buffered forever.
  const s = redactStream();
  let first = '';
  s.once('data', (c) => { first = c.toString(); });
  s.write('secret:\n' + '\n'.repeat(50));
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(first, /^secret:\n\n/);
  s.end();
});
