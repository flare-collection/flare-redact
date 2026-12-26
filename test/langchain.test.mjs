// flare-redact/langchain: the LangChain agent middleware, driven by stand-ins
// with the shapes of LangChain's messages, models and callback handlers, so no
// network and no `langchain` install.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { flareRedactMiddleware } from '../dist/langchain.js';

const EMAIL = 'alice@example.com';
const CARD = '4242 4242 4242 4242';
const PH = /\[FR_[A-Z_]+_[0-9a-f]{24}\]/g;
const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
// Distinct placeholders, in order of first appearance.
const placeholders = (value) => [...new Set([...JSON.stringify(value).matchAll(PH)].map((m) => m[0]))];
const hidden = (value) => assert.ok(!JSON.stringify(value).includes(EMAIL), JSON.stringify(value));
// A detector for a value with characters JSON escapes.
const own = (pattern) => [{ id: 'own', label: 'Own', why: 'test', pattern, default: true }];
const pieces = (text, size = 7) => text.match(new RegExp(`[\\s\\S]{1,${size}}`, 'g'));

class Message {
  constructor(type, fields) {
    const kwargs = typeof fields === 'string' ? { content: fields } : fields;
    Object.assign(this, { lc_kwargs: { ...kwargs }, type, additional_kwargs: {}, response_metadata: {} }, kwargs);
  }
}
class Human extends Message { constructor(fields) { super('human', fields); } }
class System extends Message { constructor(fields) { super('system', fields); } }
class Tool extends Message { constructor(fields) { super('tool', fields); } }
class AI extends Message { constructor(fields) { super('ai', { tool_calls: [], invalid_tool_calls: [], ...fields }); } }
class AIChunk extends Message {
  constructor(fields) {
    super('ai', { tool_call_chunks: [], ...fields });
    this.tool_calls = this.tool_call_chunks.map(({ name, args, id }) => ({ name, args: { parsedFrom: args }, id }));
    this.invalid_tool_calls = [];
  }
}

// A chat model: `reply` gets the messages and returns a message, or chunks to
// stream to the handlers. Bound to tools it is a different object, as in LangChain.
class Model {
  constructor(reply) { this.reply = reply; this.seen = []; }
  bindTools(tools) { return Object.assign(Object.create(Object.getPrototypeOf(this)), this, { tools }); }
  async invoke(messages, config) {
    this.seen.push(messages);
    const handlers = config?.callbacks ?? [];
    for (const handler of handlers) await handler.handleChatModelStart?.({}, [messages], 'run');
    let reply = await this.reply(messages, this.tools);
    if (Array.isArray(reply)) {
      const chunks = reply;
      for (const message of chunks) {
        const text = typeof message.content === 'string' ? message.content : '';
        for (const handler of handlers) await handler.handleLLMNewToken(text, {}, 'run', undefined, [], { chunk: { text, message } });
      }
      reply = new AI({ id: chunks[0].id, content: chunks.map((chunk) => chunk.content).join('') });
    }
    for (const handler of handlers) await handler.handleLLMEnd({ generations: [[{ text: reply.content, message: reply }]] }, 'run');
    return reply;
  }
}

// What the agent node does: bind the tools, call the model with the system message first.
const node = (config) => async ({ model, systemMessage, messages, tools = [] }) =>
  model.bindTools(tools).invoke(systemMessage ? [systemMessage, ...messages] : messages, config);
const call = (model, messages, { middleware = flareRedactMiddleware(), systemMessage, handler = node() } = {}) =>
  middleware.wrapModelCall({ model, messages, systemMessage }, handler);

test('the sender name and the end-user id are hidden, tool names are not', async () => {
  const model = new Model(() => new AI({ content: 'ok' }));
  let settings;
  await flareRedactMiddleware().wrapModelCall({
    model,
    messages: [new Human({ content: 'hi', name: EMAIL }), new Tool({ content: 'done', name: 'send_email', tool_call_id: 'c1' })],
    modelSettings: { user: EMAIL, safety_identifier: EMAIL, temperature: 0 },
  }, (request) => { settings = request.modelSettings; return node()(request); });
  hidden([model.seen, settings]);
  assert.equal(settings.user, model.seen[0][0].name);
  assert.deepEqual(settings, { user: settings.user, safety_identifier: settings.user, temperature: 0 });
  assert.equal(model.seen[0][1].name, 'send_email');
});

// A handler that streams to the caller, as streamMode 'messages' adds one.
function streamer() {
  const got = { tokens: [], messages: [], start: undefined, end: undefined };
  const handler = {
    lc_prefer_streaming: true,
    handleChatModelStart: (_llm, [messages]) => { got.start = messages; },
    handleLLMNewToken: (token, _idx, _run, _parent, _tags, fields) => {
      got.tokens.push(token);
      if (fields?.chunk) {
        fields.chunk.message.id ??= 'given';
        got.messages.push(fields.chunk.message);
      }
    },
    handleLLMEnd: (output) => { got.end = output.generations[0][0].message; },
  };
  return { got, handler };
}

test('the provider sees placeholders, the caller and the state real values', async () => {
  const state = [
    new Human({ content: `I am ${EMAIL}`, id: 'h1', name: 'sam' }),
    new AI({ content: '', id: 'a1', usage_metadata: { total_tokens: 3 }, tool_calls: [{ name: 'send', args: { to: EMAIL }, id: 'call_1', type: 'tool_call' }], additional_kwargs: { tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'send', arguments: `{"to":"${EMAIL}"}` } }] } }),
    new Tool({ content: `sent, card ${CARD}`, tool_call_id: 'call_1', name: 'send', artifact: { raw: EMAIL } }),
  ];
  const before = JSON.stringify(state);
  const model = new Model((messages) => new AI({ content: `Hi ${placeholders(messages)[0]}`, id: 'a2', response_metadata: { finish_reason: 'stop' } }));
  const systemMessage = new System(`You bill ${EMAIL}`);
  const reply = await call(model, state, { systemMessage });

  const [system, human, ai, tool] = model.seen[0];
  const [email, card] = placeholders(model.seen[0]);
  assert.match(email, /EMAIL/);
  assert.match(card, /CREDIT_CARD/);
  assert.equal(system.content, `You bill ${email}`);
  assert.equal(human.content, `I am ${email}`);
  assert.deepEqual(ai.tool_calls[0], { name: 'send', args: { to: email }, id: 'call_1', type: 'tool_call' });
  assert.equal(ai.additional_kwargs.tool_calls[0].function.arguments, `{"to":"${email}"}`);
  assert.equal(tool.content, `sent, card ${card}`);
  assert.ok(human instanceof Human && ai instanceof AI && tool instanceof Tool);
  assert.deepEqual([human.id, human.name, ai.id, ai.usage_metadata, tool.tool_call_id, tool.name], ['h1', 'sam', 'a1', { total_tokens: 3 }, 'call_1', 'send']);
  assert.equal(human.lc_kwargs.content, human.content, 'the serialized form follows');

  assert.equal(JSON.stringify(state), before, 'the state is not touched');
  assert.equal(systemMessage.content, `You bill ${EMAIL}`);
  assert.ok(reply instanceof AI);
  assert.equal(reply.content, `Hi ${EMAIL}`);
  assert.equal(reply.lc_kwargs.content, `Hi ${EMAIL}`);
  assert.deepEqual([reply.id, reply.response_metadata], ['a2', { finish_reason: 'stop' }]);
});

test('placeholders are the same on every turn, and a message without secrets is not copied', async () => {
  const middleware = flareRedactMiddleware();
  const model = new Model(() => new AI({ content: 'ok' }));
  const [first, plain] = [new Human(`I am ${EMAIL}`), new Human('hello')];
  await call(model, [first], { middleware });
  await call(model, [first, plain], { middleware });
  assert.equal(model.seen[1][0].content, model.seen[0][0].content);
  assert.equal(model.seen[1][1], plain);
});

test('media, ids and signatures pass through, whatever else a tool returned does not', async () => {
  const model = new Model(() => new AI({ content: 'ok' }));
  const media = new Human({ content: [
    { type: 'image', source_type: 'base64', data: PNG, mime_type: 'image/png' },
    { type: 'image_url', image_url: { url: `data:image/png;base64,${PNG}` } },
    { type: 'file', file: { filename: 'a.pdf', file_data: `data:application/pdf;base64,${PNG}` } },
    { type: 'audio', data: new Uint8Array([1, 2, 3]) },
  ] });
  const results = [
    [{ type: 'customer', id: EMAIL, name: EMAIL }],
    [{ type: 'document', id: EMAIL, status: EMAIL, __meta: EMAIL }],
    [{ type: 'file', name: 'notes.txt', data: `mail ${EMAIL}` }],
    [{ type: 'file', file: { file_data: `mail ${EMAIL}` } }],
    [{ type: 'tool_result', tool_use_id: 't', content: [{ type: 'text', text: EMAIL }] }],
    `data:text/plain;base64,aGk= then ${EMAIL}`,
  ].map((content) => new Tool({ content, tool_call_id: 'call_1' }));
  await call(model, [media, ...results]);
  const [sentMedia, ...sent] = model.seen[0];
  assert.equal(sentMedia, media);
  for (const message of sent) {
    hidden(message);
    assert.equal(message.tool_call_id, 'call_1');
  }
});

test('blocks, tool calls and JSON argument strings are restored in the reply', async () => {
  const secret = 'pa"ss\\word1234';
  const model = new Model((messages) => {
    const [p] = placeholders(messages);
    return new AI({
      content: [{ type: 'text', text: `Use ${p}` }, { type: 'tool_use', id: 'c', name: 'login', input: { key: p } }],
      tool_calls: [{ name: 'login', args: { key: p }, id: 'c' }],
      invalid_tool_calls: [{ name: 'login', args: `{"key":"${p}`, id: 'd', error: 'cut off' }],
      additional_kwargs: { tool_calls: [{ id: 'c', type: 'function', function: { name: 'login', arguments: JSON.stringify({ key: p }) } }] },
      response_metadata: { output: [{ type: 'function_call', call_id: 'c', name: 'login', arguments: JSON.stringify({ key: p }) }] },
    });
  });
  const middleware = flareRedactMiddleware({ custom: own(/pa"ss\\word1234/g) });
  const reply = await call(model, [new Human(`key ${secret}`)], { middleware });
  assert.equal(placeholders(model.seen).length, 1);
  assert.equal(reply.content[0].text, `Use ${secret}`);
  assert.deepEqual(reply.content[1], { type: 'tool_use', id: 'c', name: 'login', input: { key: secret } });
  assert.deepEqual(reply.tool_calls[0].args, { key: secret });
  assert.equal(placeholders(reply).length, 0);
  assert.deepEqual(JSON.parse(reply.additional_kwargs.tool_calls[0].function.arguments), { key: secret });
  assert.deepEqual(JSON.parse(reply.response_metadata.output[0].arguments), { key: secret });
});

test('structured output is parsed from real values', async () => {
  const model = new Model((messages) => new AI({ content: '', tool_calls: [{ name: 'extract', args: { to: placeholders(messages)[0] }, id: 'c' }] }));
  // The agent validates inside the handler, before the middleware sees the reply.
  const handler = async (request) => {
    const reply = await node()(request);
    assert.equal(reply.tool_calls[0].args.to, EMAIL);
    return { structuredResponse: reply.tool_calls[0].args, messages: [reply] };
  };
  const result = await call(model, [new Human(EMAIL)], { handler });
  hidden(model.seen);
  assert.deepEqual(result.structuredResponse, { to: EMAIL });
  assert.equal(result.messages[0].tool_calls[0].args.to, EMAIL);
});

test('reasoning keeps its placeholders, and goes back as the provider signed it', async () => {
  const shapes = [
    (text) => ({ type: 'thinking', thinking: text, signature: 'c2ln' }),
    (text) => ({ type: 'reasoning', reasoning: text, signature: 'c2ln' }),
    (text) => ({ type: 'reasoning', summary: [{ type: 'summary_text', text }], encrypted_content: 'c2ln' }),
    (text) => ({ type: 'reasoning_content', reasoningText: { text, signature: 'c2ln' } }),
    (text) => ({ type: 'reasoning', reasoning: text }),
  ];
  for (const shape of shapes) {
    let block;
    const model = new Model((messages) => {
      block ??= shape(`about ${placeholders(messages)[0]} `);
      return new AI({ content: [block, { type: 'text', text: placeholders(messages)[0] }], additional_kwargs: { reasoning_content: block, reasoning: block }, response_metadata: { output: [block] } });
    });
    const middleware = flareRedactMiddleware();
    const question = new Human(`I am ${EMAIL}`);
    const reply = await call(model, [question], { middleware });
    assert.deepEqual(reply.content, [block, { type: 'text', text: EMAIL }]);
    assert.deepEqual([reply.additional_kwargs.reasoning_content, reply.additional_kwargs.reasoning, reply.response_metadata.output], [block, block, [block]]);
    // The state read back from JSON, on the next turn.
    const stored = new AI(JSON.parse(JSON.stringify({ ...reply, lc_kwargs: undefined })));
    await call(model, [question, stored], { middleware });
    const [, sent] = model.seen[1];
    assert.deepEqual(sent.content[0], block);
    assert.deepEqual([sent.additional_kwargs.reasoning_content, sent.response_metadata.output], [block, [block]]);
    hidden(model.seen);
  }
});

test('reasoning without a signature is redacted when it is sent, and so is a tool result that looks signed', async () => {
  const model = new Model(() => new AI({ content: 'ok' }));
  const thought = { type: 'reasoning', reasoning: `about ${EMAIL}` };
  const open = new AI({ content: [thought], additional_kwargs: { reasoning_content: `about ${EMAIL}`, reasoning_details: [{ type: 'reasoning.text', text: EMAIL }] } });
  const tool = new Tool({ content: [{ type: 'thinking', thinking: `about ${EMAIL}`, signature: 'c2ln' }], tool_call_id: 'c' });
  await call(model, [open, tool]);
  hidden(model.seen);
  assert.equal(model.seen[0][1].content[0].signature, 'c2ln');
  // Signed before this middleware was there: the provider's own words, unchanged.
  const signed = new AI({ content: [{ ...thought, signature: 'c2ln' }] });
  await call(model, [signed]);
  assert.equal(model.seen[1][0], signed);
});

test('a stream shows real values, with a placeholder split over chunks and a last [', async () => {
  const { got, handler } = streamer();
  const tracer = { ...streamer() };
  delete tracer.handler.lc_prefer_streaming;
  let chunks;
  const model = new Model((messages) => (chunks = pieces(`Hi ${placeholders(messages)[0]}, [see] [`).map((content) => new AIChunk({ content }))));
  const reply = await call(model, [new Human(EMAIL)], { handler: node({ callbacks: [handler, tracer.handler] }) });

  assert.equal(got.tokens.join(''), `Hi ${EMAIL}, [see] [`);
  assert.equal(got.messages.map((message) => message.content).join(''), `Hi ${EMAIL}, [see] [`);
  assert.ok(got.tokens.filter(Boolean).length > 3, 'still in pieces');
  assert.ok(got.messages.every((message) => message instanceof AIChunk && placeholders(message).length === 0));
  assert.equal(got.start[0].content, EMAIL);
  assert.equal(got.end.content, `Hi ${EMAIL}, [see] [`);
  assert.equal(reply.content, `Hi ${EMAIL}, [see] [`);
  // The model joins these chunks: they keep its text, and take the id the handler gave.
  assert.equal(chunks.map((chunk) => chunk.content).join(''), `Hi ${placeholders(model.seen)[0]}, [see] [`);
  assert.equal(chunks[0].id, 'given');
  assert.match(tracer.got.tokens.join(''), PH, 'a tracer sees what the provider sees');
});

test('streamed tool arguments and blocks are restored by index', async () => {
  const { got, handler } = streamer();
  const secret = 'pa"ss1234word';
  const model = new Model((messages) => {
    const [p] = placeholders(messages);
    const args = (index) => pieces(JSON.stringify({ key: p })).map((part) => ({ index, args: part, type: 'tool_call_chunk' }));
    const [a, b] = [args(0), args(1)];
    return [
      ...pieces(`say ${p}`).map((text) => new AIChunk({ content: [{ type: 'text', index: 0, text }] })),
      ...a.map((part, i) => new AIChunk({ content: [], tool_call_chunks: [part, b[i]] })),
    ];
  });
  const middleware = flareRedactMiddleware({ custom: own(/pa"ss1234word/g) });
  await call(model, [new Human(secret)], { middleware, handler: node({ callbacks: [handler] }) });
  assert.equal(got.messages.flatMap((message) => message.content).map((block) => block.text).join(''), `say ${secret}`);
  for (const index of [0, 1]) {
    const json = got.messages.flatMap((message) => message.tool_call_chunks).filter((part) => part.index === index).map((part) => part.args).join('');
    assert.deepEqual(JSON.parse(json), { key: secret });
  }
  const calls = got.messages.flatMap((message) => message.tool_calls);
  assert.ok(calls.length > 0 && calls.every((toolCall) => placeholders(toolCall).length === 0));
});

test('streamed reasoning keeps its placeholders, the text after it does not', async () => {
  const { got, handler } = streamer();
  let p;
  const model = new Model((messages) => {
    [p] = placeholders(messages);
    return [
      ...pieces(`about ${p}`).map((thinking) => new AIChunk({ content: [{ type: 'thinking', index: 0, thinking }], additional_kwargs: { reasoning_content: thinking } })),
      new AIChunk({ content: [{ type: 'thinking', index: 0, signature: 'c2ln' }] }),
      ...pieces(`I am ${p}`).map((text) => new AIChunk({ content: [{ type: 'text', index: 1, text }] })),
    ];
  });
  await call(model, [new Human(EMAIL)], { handler: node({ callbacks: [handler] }) });
  const blocks = got.messages.flatMap((message) => message.content);
  const joined = (key) => blocks.map((block) => block[key] ?? '').join('');
  assert.deepEqual([joined('thinking'), joined('signature'), joined('text')], [`about ${p}`, 'c2ln', `I am ${EMAIL}`]);
  assert.equal(got.messages.map((message) => message.additional_kwargs.reasoning_content ?? '').join(''), `about ${p}`);
});

test('a model swapped in later streams real values, and the run config is put back', async () => {
  const key = Symbol.for('ls:tracing_async_local_storage');
  const had = globalThis[key];
  const storage = (globalThis[key] = new AsyncLocalStorage());
  try {
    const { got, handler } = streamer();
    const callbacks = [handler];
    const config = { callbacks };
    const other = new Model((messages) => pieces(`Hi ${placeholders(messages)[0]}`).map((content) => new AIChunk({ content })));
    const run = (next) => storage.run({ extra: { [Symbol.for('lc:child_config')]: config } }, () => call(new Model(), [new Human(EMAIL)], { handler: next }));
    const reply = await run((request) => node(config)({ ...request, model: other }));
    hidden(other.seen);
    assert.equal(reply.content, `Hi ${EMAIL}`);
    assert.equal(got.tokens.join(''), `Hi ${EMAIL}`);
    assert.equal(config.callbacks, callbacks);
    await assert.rejects(run(async () => { throw new Error('down'); }), /down/);
    assert.equal(config.callbacks, callbacks);
  } finally {
    globalThis[key] = had;
  }
});

test('text a later middleware adds is redacted, and nothing twice', async () => {
  const model = new Model((messages) => new AI({ content: placeholders(messages).join(' ') }));
  const systemMessage = new System('password: hunter2hunter2');
  const reply = await call(model, [new Human(`I am ${EMAIL}`)], {
    systemMessage,
    // LangChain copies a changed system message once more.
    handler: (request) => {
      hidden(request.messages);
      return node()({ ...request, systemMessage: new System({ ...request.systemMessage }), messages: [new Human(`${request.messages[0].content}, card ${CARD}`)] });
    },
  });
  const [system, human] = model.seen[0];
  assert.match(system.content, /^password: \[FR_[A-Z_]+_[0-9a-f]{24}\]$/);
  assert.match(human.content, /^I am \[FR_EMAIL_[0-9a-f]{24}\], card \[FR_CREDIT_CARD_[0-9a-f]{24}\]$/);
  assert.equal(reply.content, `hunter2hunter2 ${EMAIL} ${CARD}`);
});

test('text a later middleware adds by editing a message in place is redacted', async () => {
  const model = new Model((messages) => new AI({ content: placeholders(messages).join(' ') }));
  const history = [new Human({ content: [{ type: 'text', text: `I am ${EMAIL}` }] }), new Human('hello')];
  await call(model, history, {
    systemMessage: new System({ content: [{ type: 'text', text: 'Be nice.' }] }),
    handler: (request) => {
      request.systemMessage.content.push({ type: 'text', text: `card ${CARD}` });
      request.messages[0].content.push({ type: 'text', text: 'password: hunter2hunter2' });
      request.messages[1].content += ' bob@corp.com and hunter2hunter2';
      return node()({ ...request, systemMessage: new System({ ...request.systemMessage }) });
    },
  });
  const sent = JSON.stringify(model.seen);
  for (const value of [EMAIL, CARD, 'hunter2hunter2', 'bob@corp.com']) assert.ok(!sent.includes(value), value);
  assert.equal(placeholders(model.seen).length, 4);
});

test('member names in tool arguments are hidden and restored', async () => {
  const args = (messages) => ({ quota: { [placeholders(messages)[0]]: 5 }, list: [{ [placeholders(messages)[0]]: placeholders(messages)[0] }] });
  const model = new Model((messages) => new AI({ content: '', tool_calls: [{ name: 'set', args: args(messages), id: 'c' }] }));
  const asked = new Human(`give ${EMAIL} 5`);
  const reply = await call(model, [asked]);
  assert.deepEqual(reply.tool_calls[0].args, { quota: { [EMAIL]: 5 }, list: [{ [EMAIL]: EMAIL }] });
  await call(model, [asked, reply, new Tool({ content: [{ type: 'json', data: { [CARD]: 1 } }], tool_call_id: 'c' })]);
  hidden(model.seen);
  assert.ok(!JSON.stringify(model.seen).includes(CARD));
  // A name found first in the arguments is hidden in the text before them too.
  await call(model, [new Human('is hunter2hunter2 ok?'), new AI({ content: '', tool_calls: [{ name: 'set', args: { 'password: hunter2hunter2': 1 }, id: 'c' }] })]);
  assert.ok(!JSON.stringify(model.seen.at(-1)).includes('hunter2hunter2'));
});

test('a value first found in added text is hidden in the messages before it too', async () => {
  const model = new Model(() => new AI({ content: 'ok' }));
  const systemMessage = new System('The code word is tr0ub4dor.');
  const early = [
    new Human('I set it to tr0ub4dor'),
    new AI({ content: [{ type: 'text', text: 'Is tr0ub4dor new?' }], tool_calls: [{ name: 'set', args: { to: 'tr0ub4dor' }, id: 'c' }] }),
    new Human('nothing here'),
  ];
  await call(model, early, { systemMessage, handler: (request) => node()({ ...request, messages: [...request.messages, new Human('password: tr0ub4dor')] }) });
  const [sent] = model.seen;
  assert.ok(!JSON.stringify(sent).includes('tr0ub4dor'), JSON.stringify(sent));
  const [p, ...others] = placeholders(sent);
  assert.deepEqual(others, []);
  assert.deepEqual([sent[0].content, sent[1].content], [`The code word is ${p}.`, `I set it to ${p}`]);
  assert.deepEqual(sent[2].tool_calls, [{ name: 'set', args: { to: p }, id: 'c' }]);
  assert.equal(sent[3], early[2]);
  assert.equal(early[0].content, 'I set it to tr0ub4dor');
});

test('a later middleware that asks the model itself gets the same cover', async () => {
  const model = new Model((messages) => new AI({ content: `saw ${placeholders(messages).length}: ${placeholders(messages).at(-1)}` }));
  model.pipe = function pipe(next) { return { invoke: async (input) => next(await this.invoke(input)) }; };
  model.streamEvents = function streamEvents(input) { this.seen.push(input); return []; };
  model._streamIterator = async function* stream(input) {
    this.seen.push(input);
    for (const content of pieces(`for ${placeholders(input).at(-1)}`)) yield new AIChunk({ content });
  };
  model.stream = async function stream(...args) { return this._streamIterator(...args); };
  const answers = [];
  await call(model, [new Human(`I am ${EMAIL}`)], {
    handler: async (request) => {
      const input = [...request.messages, new Human(`card ${CARD}`)];
      answers.push((await request.model.invoke(input)).content);
      answers.push((await request.model.bindTools([]).invoke(input)).content);
      // A parser at the end of a chain reads real values.
      answers.push(await request.model.pipe((message) => message.content).invoke(input));
      let text = '';
      for await (const chunk of await request.model.stream(input)) text += chunk.content;
      answers.push(text);
      request.model.streamEvents(input, { version: 'v3' });
      return node()(request);
    },
  });
  assert.deepEqual(answers, [`saw 2: ${CARD}`, `saw 2: ${CARD}`, `saw 2: ${CARD}`, `for ${CARD}`]);
  assert.equal(model.seen.length, 6);
  hidden(model.seen);
  assert.ok(!JSON.stringify(model.seen).includes(CARD));
});

test('runs do not share values, and a model error is passed on as it is', async () => {
  const middleware = flareRedactMiddleware();
  let foreign;
  const model = new Model(async (messages) => {
    const [mine] = placeholders(messages);
    await new Promise((resolve) => setTimeout(resolve, 2));
    return new AI({ content: `${mine} ${(foreign ??= mine)}` });
  });
  const [one, two] = await Promise.all(['one@example.com', 'two@example.com'].map((email) => call(model, [new Human(email)], { middleware })));
  assert.equal(one.content, 'one@example.com one@example.com');
  assert.equal(two.content, `two@example.com ${foreign}`);

  const error = new Error('overloaded');
  await assert.rejects(call(new Model(() => { throw error; }), [new Human(EMAIL)], { middleware }), (caught) => caught === error);
});

test('it has the shape createAgent expects, and a wrong option fails at setup', () => {
  const middleware = flareRedactMiddleware({ preset: 'llm' });
  assert.equal(middleware.name, 'flareRedactMiddleware');
  assert.equal(middleware[Symbol.for('AgentMiddleware')], true);
  assert.throws(() => flareRedactMiddleware({ preset: 'nope' }), /preset/i);
});
