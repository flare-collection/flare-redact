import { test } from 'node:test';
import assert from 'node:assert/strict';
import { wrapFetch } from '../dist/fetch.js';

function capture() {
  const calls = [];
  const fetchImpl = async (input, init) => {
    calls.push({ input, init });
    return { ok: true };
  };
  return { fetchImpl, calls };
}

test('redacts the body for a configured host only', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: ['api.segment.io'] });
  await fetch('https://api.segment.io/track', { method: 'POST', body: JSON.stringify({ email: 'bob@x.io' }) });
  assert.equal(calls[0].init.body, JSON.stringify({ email: 'b***@***' }));
});

test('leaves other hosts untouched', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: ['api.segment.io'] });
  const body = JSON.stringify({ email: 'bob@x.io' });
  await fetch('https://api.myapp.com/checkout', { method: 'POST', body });
  assert.equal(calls[0].init.body, body); // real API call: PII intact
});

test('matches parent domains', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: ['segment.io'] });
  await fetch('https://cdn.segment.io/v1', { method: 'POST', body: JSON.stringify({ card: '4242 4242 4242 4242' }) });
  assert.match(calls[0].init.body, /\*\*\*\* 4242/);
});

test('redacts a non-JSON text body too', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: ['logs.example.com'] });
  await fetch('https://logs.example.com', { method: 'POST', body: 'user bob@x.io logged in' });
  assert.equal(calls[0].init.body, 'user b***@*** logged in');
});

test('with no hosts configured, nothing is redacted', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl);
  const body = JSON.stringify({ email: 'bob@x.io' });
  await fetch('https://anywhere.com', { method: 'POST', body });
  assert.equal(calls[0].init.body, body);
});

test('a /g host pattern matches on every call, not every other one', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: [/segment/g] });
  for (let i = 0; i < 3; i++) await fetch('https://api.segment.io/t', { method: 'POST', body: 'mail bob@x.io' });
  assert.deepEqual(calls.map((call) => call.init.body), ['mail b***@***', 'mail b***@***', 'mail b***@***']);
});

test('URLSearchParams and FormData bodies are redacted too; a Blob is sent as it is', async () => {
  const { fetchImpl, calls } = capture();
  const fetch = wrapFetch(fetchImpl, { hosts: ['api.segment.io'] });
  await fetch('https://api.segment.io/t', { method: 'POST', body: new URLSearchParams('email=bob%40x.io&page=2') });
  const form = new FormData();
  form.append('password', 'hunter22');
  await fetch('https://api.segment.io/t', { method: 'POST', body: form });
  const blob = new Blob(['bob@x.io']);
  await fetch('https://api.segment.io/t', { method: 'POST', body: blob });
  assert.equal(calls[0].init.body.toString(), 'email=b***%40***&page=2');
  assert.equal(calls[1].init.body.get('password'), '***');
  assert.equal(calls[2].init.body, blob);
});
