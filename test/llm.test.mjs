import { test } from 'node:test';
import assert from 'node:assert/strict';
import { wrapOpenAI, wrapAnthropic, redactPrompt } from '../dist/llm.js';

const EMAIL = 'alice@corp.com';

test('redactPrompt hides PII and the vault restores it', () => {
  const { text, vault } = redactPrompt(`contact ${EMAIL}`);
  assert.doesNotMatch(text, /alice@corp\.com/);
  assert.equal(vault.restore(text), `contact ${EMAIL}`);
});

test('wrapOpenAI redacts the outgoing prompt and restores the reply', async () => {
  let seenByModel;
  const client = {
    chat: {
      completions: {
        create: async (params) => {
          seenByModel = params.messages[0].content;
          // the "model" references the placeholder it was given in its answer
          const ph = seenByModel.match(/\[FR_EMAIL_[0-9a-f]{24}\]/)[0];
          return { choices: [{ message: { role: 'assistant', content: `sure, I'll email ${ph}` } }] };
        },
      },
    },
  };
  wrapOpenAI(client);
  const res = await client.chat.completions.create({
    model: 'gpt-x',
    messages: [{ role: 'user', content: `write to ${EMAIL}` }],
  });
  assert.doesNotMatch(seenByModel, /alice@corp\.com/); // model never saw the real email
  assert.match(seenByModel, /\[FR_EMAIL_[0-9a-f]{24}\]/);
  assert.equal(res.choices[0].message.content, `sure, I'll email ${EMAIL}`); // restored for the app
});

test('wrapOpenAI restores across streamed chunks (placeholder split in two)', async () => {
  const client = {
    chat: {
      completions: {
        create: async (params) => {
          const ph = params.messages[0].content.match(/\[FR_EMAIL_[0-9a-f]{24}\]/)[0];
          const pieces = ['mailing ', ph.slice(0, 4), ph.slice(4), ' now'];
          return (async function* () {
            for (const p of pieces) yield { choices: [{ index: 0, delta: { content: p } }] };
          })();
        },
      },
    },
  };
  wrapOpenAI(client);
  const stream = await client.chat.completions.create({
    messages: [{ role: 'user', content: `send to ${EMAIL}` }],
    stream: true,
  });
  let text = '';
  for await (const chunk of stream) text += chunk.choices?.[0]?.delta?.content ?? '';
  assert.equal(text, `mailing ${EMAIL} now`);
});

test('wrapAnthropic redacts messages and system, restores content blocks', async () => {
  let seenSystem, seenMsg;
  const client = {
    messages: {
      create: async (params) => {
        seenSystem = params.system;
        seenMsg = params.messages[0].content;
        const ph = seenMsg.match(/\[FR_EMAIL_[0-9a-f]{24}\]/)[0];
        return { content: [{ type: 'text', text: `noted ${ph}` }] };
      },
    },
  };
  wrapAnthropic(client);
  const res = await client.messages.create({
    model: 'claude-x',
    system: `admin is ${EMAIL}`,
    messages: [{ role: 'user', content: `ping ${EMAIL}` }],
  });
  assert.doesNotMatch(seenSystem, /alice@corp\.com/);
  assert.doesNotMatch(seenMsg, /alice@corp\.com/);
  assert.equal(res.content[0].text, `noted ${EMAIL}`);
});

test('wrapOpenAI throws on a client of the wrong shape', () => {
  assert.throws(() => wrapOpenAI({}), /chat\.completions\.create/);
});

const PH = /\[FR_EMAIL_[0-9a-f]{24}\]/;

test('wrapOpenAI redacts user and metadata in chat completions', async () => {
  let seen;
  const client = { chat: { completions: { create: async (params) => { seen = params; return { choices: [] }; } } } };
  wrapOpenAI(client);
  await client.chat.completions.create({
    messages: [{ role: 'user', content: 'hi' }],
    user: EMAIL,
    metadata: { customer: EMAIL, plan: 'pro' },
  });
  assert.match(seen.user, PH);
  assert.match(seen.metadata.customer, PH);
  assert.equal(seen.metadata.plan, 'pro');
  assert.doesNotMatch(JSON.stringify(seen), /alice@corp\.com/);
});

test('wrapOpenAI covers the Responses API: input, instructions, user, metadata and the reply', async () => {
  let seen;
  const client = {
    responses: {
      create: async (params) => {
        seen = params;
        const ph = JSON.stringify(params.input).match(PH)[0];
        return {
          output: [
            { type: 'message', content: [{ type: 'output_text', text: `I'll email ${ph}` }] },
            { type: 'function_call', name: 'send', arguments: JSON.stringify({ to: ph }) },
          ],
          output_text: `I'll email ${ph}`,
          metadata: params.metadata,
        };
      },
    },
  };
  wrapOpenAI(client);
  const res = await client.responses.create({
    input: [{ role: 'user', content: [{ type: 'input_text', text: `write to ${EMAIL}` }] }],
    instructions: `cc ${EMAIL}`,
    user: EMAIL,
    metadata: { customer: EMAIL },
  });
  assert.doesNotMatch(JSON.stringify(seen), /alice@corp\.com/);
  assert.match(seen.instructions, PH);
  assert.match(seen.user, PH);
  assert.equal(res.output_text, `I'll email ${EMAIL}`);
  assert.equal(res.output[0].content[0].text, `I'll email ${EMAIL}`);
  assert.deepEqual(JSON.parse(res.output[1].arguments), { to: EMAIL });
  assert.equal(res.metadata.customer, EMAIL);
});

test('wrapOpenAI accepts a plain string as Responses input', async () => {
  let seen;
  const client = { responses: { create: async (params) => { seen = params; return { output_text: 'ok' }; } } };
  wrapOpenAI(client);
  await client.responses.create({ input: `write to ${EMAIL}` });
  assert.match(seen.input, PH);
  assert.doesNotMatch(seen.input, /alice@corp\.com/);
});

test('wrapOpenAI restores Responses stream deltas split inside a placeholder', async () => {
  const client = {
    responses: {
      create: async (params) => {
        const ph = params.input.match(PH)[0];
        const args = JSON.stringify({ to: ph });
        return (async function* () {
          // The reply ends in "[F", which could start a placeholder, so it is
          // held back until the done event shows the text is complete.
          for (const delta of ['mailing ', ph.slice(0, 5), ph.slice(5), ' [F']) {
            yield { type: 'response.output_text.delta', item_id: 'm1', output_index: 0, content_index: 0, delta };
          }
          yield { type: 'response.output_text.done', item_id: 'm1', output_index: 0, content_index: 0, text: `mailing ${ph} [F` };
          yield { type: 'response.function_call_arguments.delta', item_id: 'f1', output_index: 1, delta: args.slice(0, 12) };
          yield { type: 'response.function_call_arguments.delta', item_id: 'f1', output_index: 1, delta: args.slice(12) };
          yield { type: 'response.function_call_arguments.done', item_id: 'f1', output_index: 1, arguments: args };
          yield { type: 'response.completed', response: { output_text: `mailing ${ph} [F` } };
        })();
      },
    },
  };
  wrapOpenAI(client);
  const stream = await client.responses.create({ input: `send to ${EMAIL}`, stream: true });
  const events = [];
  for await (const event of stream) events.push(event);
  assert.doesNotMatch(JSON.stringify(events), /FR_EMAIL/);

  const done = events.find((e) => e.type === 'response.output_text.done');
  const doneAt = events.indexOf(done);
  const deltas = events.slice(0, doneAt).filter((e) => e.type === 'response.output_text.delta');
  assert.equal(deltas.map((e) => e.delta).join(''), `mailing ${EMAIL} [F`, 'every piece arrives before its done event');
  assert.deepEqual(deltas.at(-1), { type: 'response.output_text.delta', delta: '[F', item_id: 'm1', output_index: 0, content_index: 0 });
  assert.equal(done.text, `mailing ${EMAIL} [F`);

  const args = events.filter((e) => e.type === 'response.function_call_arguments.delta').map((e) => e.delta).join('');
  assert.deepEqual(JSON.parse(args), { to: EMAIL });
  assert.equal(events.at(-1).response.output_text, `mailing ${EMAIL} [F`);
});

test('wrapAnthropic redacts metadata', async () => {
  let seen;
  const client = { messages: { create: async (params) => { seen = params; return { content: [] }; } } };
  wrapAnthropic(client);
  await client.messages.create({ messages: [{ role: 'user', content: 'hi' }], metadata: { user_id: EMAIL } });
  assert.match(seen.metadata.user_id, PH);
});

test('wrapOpenAI wraps Chat Completions and Responses once each', async () => {
  let calls = 0;
  const client = {
    chat: { completions: { create: async () => { calls++; return { choices: [] }; } } },
    responses: { create: async () => { calls++; return {}; } },
  };
  wrapOpenAI(client);
  wrapOpenAI(client);
  await client.chat.completions.create({ messages: [] });
  await client.responses.create({ input: 'x' });
  assert.equal(calls, 2);
  assert.throws(() => wrapOpenAI({ chat: {} }), /responses\.create/);
});

test('wrapped clients keep placeholders across calls, so the prompt cache holds', async () => {
  // A chat app resends the conversation on every call. Fresh placeholders per
  // call would change the prompt prefix and miss the provider's prompt cache.
  const seen = [];
  const anthropic = () => ({ messages: { create: async (params) => { seen.push(JSON.stringify(params)); return { content: [] }; } } });
  const turn = { model: 'claude-x', system: `admin is ${EMAIL}`, messages: [{ role: 'user', content: `ping ${EMAIL}` }] };
  const a = wrapAnthropic(anthropic());
  await a.messages.create(turn);
  await a.messages.create(turn);
  assert.equal(seen[1], seen[0], 'the same call sends the same text');
  assert.match(seen[0], /\[FR_EMAIL_[0-9a-f]{24}\]/);
  // Another wrapped client draws its own key.
  await wrapAnthropic(anthropic()).messages.create(turn);
  assert.notEqual(seen[2], seen[0]);
  // Turned off, every call gets fresh placeholders.
  const off = wrapAnthropic(anthropic(), { stablePlaceholders: false });
  await off.messages.create(turn);
  await off.messages.create(turn);
  assert.notEqual(seen[4], seen[3]);
  // A key of your own is used as given, across clients and restarts.
  const key = 'k'.repeat(32);
  await wrapAnthropic(anthropic(), { placeholderKey: key }).messages.create(turn);
  await wrapAnthropic(anthropic(), { placeholderKey: key }).messages.create(turn);
  assert.equal(seen[6], seen[5]);

  const sent = [];
  const openai = wrapOpenAI({ chat: { completions: { create: async (params) => { sent.push(JSON.stringify(params)); return { choices: [] }; } } } });
  const chat = { model: 'gpt-x', messages: [{ role: 'user', content: `ping ${EMAIL}` }] };
  await openai.chat.completions.create(chat);
  await openai.chat.completions.create(chat);
  assert.equal(sent[1], sent[0]);
});

test('wrapAnthropic sends a held tail before content_block_stop, not after message_stop', async () => {
  const client = {
    messages: {
      create: async () => (async function* () {
        yield { type: 'message_start', message: { content: [] } };
        yield { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } };
        // A trailing "[" could start a placeholder, so the restorer holds it.
        yield { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'See the list [' } };
        yield { type: 'content_block_stop', index: 0 };
        yield { type: 'message_delta', delta: { stop_reason: 'end_turn' } };
        yield { type: 'message_stop' };
      })(),
    },
  };
  wrapAnthropic(client);
  const stream = await client.messages.create({ stream: true, messages: [{ role: 'user', content: `mail ${EMAIL}` }] });
  const events = [];
  for await (const event of stream) events.push(event);
  const types = events.map((event) => event.type);
  const stop = types.indexOf('content_block_stop');
  const text = events.slice(0, stop).map((event) => event.delta?.text ?? '').join('');
  assert.equal(text, 'See the list [', 'the whole block text arrives before its stop event');
  assert.equal(types.at(-1), 'message_stop', 'nothing follows message_stop');
  assert.equal(types.filter((type) => type === 'content_block_delta').length, 2);
});

test('a value found in a later field is hidden in the earlier ones', async () => {
  let sent;
  const client = wrapOpenAI({ responses: { create: async (params) => ((sent = params), { output: [] }) } });
  await client.responses.create({ input: 'use hunter2xyz', instructions: 'password: hunter2xyz', user: null });
  assert.ok(!JSON.stringify(sent).includes('hunter2xyz'));
  assert.equal(sent.user, null);
});
