// flare-redact/langchain with the real LangChain, which this package does not
// depend on: every test here skips when it is not installed. The model is a
// fake that records what it is sent, or a provider package whose `fetch`
// records the request body and answers in the provider's own format, so there
// is no network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { flareRedactMiddleware } from '../dist/langchain.js';

async function load(name) {
  try {
    return await import(name);
  } catch (error) {
    // Not installed. A package that is there but broken still fails the run.
    if (error.code === 'ERR_MODULE_NOT_FOUND' && error.message.includes(`'${name}'`)) return undefined;
    throw error;
  }
}

const langchain = await load('langchain');
const { createAgent, createMiddleware, llmToolSelectorMiddleware, modelFallbackMiddleware, providerStrategy, tool, toolStrategy } = langchain ?? {};
const { BaseChatModel } = (langchain && await load('@langchain/core/language_models/chat_models')) ?? { BaseChatModel: class {} };
const { AIMessage, AIMessageChunk, HumanMessage, SystemMessage, ToolMessage, mapChatMessagesToStoredMessages, mapStoredMessagesToChatMessages } = (langchain && await load('@langchain/core/messages')) ?? {};
const { ChatGenerationChunk } = (langchain && await load('@langchain/core/outputs')) ?? {};
const { MemorySaver } = (langchain && await load('@langchain/langgraph')) ?? {};
const { z } = (langchain && await load('zod')) ?? {};
const openai = langchain && await load('@langchain/openai');
const anthropic = langchain && await load('@langchain/anthropic');
const google = langchain && await load('@langchain/google-genai');

const needs = (module, name) => ({ skip: module ? false : `${name} is not installed` });
const agentTest = (name, fn) => test(name, needs(langchain, 'langchain'), fn);

const EMAIL = 'ada@example.com';
const CARD = '4242 4242 4242 4242';
const KEY = `ghp_${'a1B2'.repeat(9)}`;
const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
const email = (value) => (typeof value === 'string' ? value : JSON.stringify(value)).match(/\[FR_EMAIL_[0-9a-f]{24}\]/)?.[0];
const card = (text) => text.match(/\[FR_CREDIT_CARD_[0-9a-f]{24}\]/)?.[0];
const pieces = (text, size = 7) => text.match(new RegExp(`[\\s\\S]{1,${size}}`, 'g'));
const ask = (content) => ({ messages: [{ role: 'user', content }] });

const clean = (value) => {
  const text = JSON.stringify(value);
  for (const secret of [EMAIL, CARD, KEY]) assert.ok(!text.includes(secret), `leaked ${secret} in ${text}`);
};
// Reasoning keeps its placeholders, so it is left out here.
const real = (value) => assert.doesNotMatch(
  JSON.stringify(value, (key, item) => (/^reasoning/.test(key) || /^(?:thinking|reasoning)/.test(item?.type ?? '') ? undefined : item)) ?? '',
  /FR_[A-Z]/,
);

async function streamed(agent, input, config) {
  const chunks = [];
  let final;
  for await (const [mode, data] of await agent.stream(input, { ...config, streamMode: ['messages', 'values'] })) {
    if (mode === 'messages') chunks.push(data[0]);
    else final = data;
  }
  return { chunks, final, text: (id) => chunks.filter((chunk) => chunk.id === id).map((chunk) => chunk.text).join('') };
}

// `reply(text, turn)` gets the request as JSON and returns the fields of a
// message, a message, or a list of chunk fields when the model streams.
class FakeModel extends BaseChatModel {
  constructor(reply, { stream = false } = {}) {
    super({});
    this.reply = reply;
    this.seen = [];
    this.options = [];
    if (!stream) this._streamResponseChunks = BaseChatModel.prototype._streamResponseChunks;
  }
  _llmType() { return 'fake'; }
  bindTools(tools, options) { return this.withConfig({ tools, ...options }); }
  get toolName() { return this.options.at(-1).tools.at(-1).function.name; }
  ask(messages, options) {
    const wire = JSON.stringify(messages.map((message) => message.toDict()));
    this.seen.push(messages);
    this.options.push(options);
    return this.reply(wire, this.seen.length);
  }
  get wire() { return this.seen.map((messages) => messages.map((message) => message.toDict())); }
  async _generate(messages, options) {
    const reply = await this.ask(messages, options);
    const message = AIMessage.isInstance(reply) ? reply : new AIMessage(reply);
    return { generations: [{ text: message.text, message }] };
  }
  async *_streamResponseChunks(messages, options, runManager) {
    for (const fields of await this.ask(messages, options)) {
      const message = new AIMessageChunk(fields);
      const chunk = new ChatGenerationChunk({ text: message.text, message });
      yield chunk;
      await runManager?.handleLLMNewToken(chunk.text, undefined, undefined, undefined, undefined, { chunk });
    }
  }
}

const lookup = (calls) => tool(async (args) => {
  calls.push(args);
  return `Customer ${args.to} pays with ${CARD}, token ${KEY}`;
}, { name: 'lookup', description: 'Look up a customer', schema: z.object({ to: z.string().email() }) });

// ---- The agent loop

agentTest('LangChain: several turns with a tool call', async () => {
  const calls = [];
  const model = new FakeModel((text, turn) => (turn % 2
    ? { content: `Looking up ${email(text)}`, tool_calls: [{ name: 'lookup', args: { to: email(text) }, id: `call_${turn}`, type: 'tool_call' }], additional_kwargs: { tool_calls: [{ id: `call_${turn}`, type: 'function', function: { name: 'lookup', arguments: JSON.stringify({ to: email(text) }) } }] }, usage_metadata: { input_tokens: 1, output_tokens: 2, total_tokens: 3 } }
    : { content: `Found ${email(text)}, card ${card(text)}` }));
  const agent = createAgent({ model, tools: [lookup(calls)], systemPrompt: `Bill ${EMAIL}`, checkpointer: new MemorySaver(), middleware: [flareRedactMiddleware()] });
  const config = { configurable: { thread_id: '1' } };
  const first = await agent.invoke({ messages: [new HumanMessage({ content: `Who is ${EMAIL}?`, id: 'h1', name: 'sam' })] }, config);
  const second = await agent.invoke(ask('And again?'), config);

  assert.equal(model.seen.length, 4);
  clean(model.wire);
  assert.deepEqual(calls, [{ to: EMAIL }, { to: EMAIL }]);
  real(second);
  assert.equal(second.messages.at(-1).content, `Found ${EMAIL}, card ${CARD}`);
  // For the prompt cache every request starts with the one before it.
  for (let i = 1; i < 4; i++) {
    const [before, after] = [model.seen[i - 1], model.seen[i]].map((list) => list.map((m) => JSON.stringify([m.type, m.content, m.tool_calls])));
    assert.deepEqual(after.slice(0, before.length), before);
  }
  const [human, ai, result] = first.messages;
  assert.ok(HumanMessage.isInstance(human) && human.id === 'h1' && human.name === 'sam');
  assert.deepEqual(ai.usage_metadata, { input_tokens: 1, output_tokens: 2, total_tokens: 3 });
  assert.equal(ai.additional_kwargs.tool_calls[0].function.arguments, JSON.stringify({ to: EMAIL }));
  assert.deepEqual(ai.toDict().data.tool_calls[0].args, { to: EMAIL }, 'the serialized form is real too');
  assert.equal(result.tool_call_id, 'call_1');
  const sent = model.seen[1];
  assert.ok(SystemMessage.isInstance(sent[0]) && ToolMessage.isInstance(sent[3]));
  assert.deepEqual([sent[1].id, sent[1].name, sent[3].tool_call_id, sent[3].name], ['h1', 'sam', 'call_1', 'lookup']);
});

agentTest('LangChain: the message stream has real values, with split placeholders and a last [', async () => {
  const calls = [];
  const model = new FakeModel((text, turn) => (turn === 1
    ? [{ content: '', id: 'one', tool_call_chunks: [{ index: 0, id: 'call_1', name: 'lookup', args: '', type: 'tool_call_chunk' }] },
      ...pieces(JSON.stringify({ to: email(text) }), 5).map((args) => ({ content: '', id: 'one', tool_call_chunks: [{ index: 0, args, type: 'tool_call_chunk' }] }))]
    : [...pieces(`Mail ${email(text)} or [see] list [`).map((content) => ({ content, id: 'two' })),
      { content: '', id: 'two', usage_metadata: { input_tokens: 5, output_tokens: 6, total_tokens: 11 } }]), { stream: true });
  const agent = createAgent({ model, tools: [lookup(calls)], middleware: [flareRedactMiddleware()] });
  const { chunks, final, text } = await streamed(agent, ask(`Mail ${EMAIL}`));
  clean(model.wire);
  real(chunks);
  real(final);
  assert.equal(text('two'), `Mail ${EMAIL} or [see] list [`);
  assert.ok(chunks.filter((chunk) => chunk.id === 'two' && chunk.content).length > 4, 'still piece by piece');
  const joined = (id) => chunks.filter((chunk) => chunk.id === id).reduce((a, b) => a.concat(b));
  assert.deepEqual(joined('one').tool_calls[0].args, { to: EMAIL });
  assert.equal(joined('two').usage_metadata.total_tokens, 11);
  assert.deepEqual(calls, [{ to: EMAIL }]);
  assert.equal(final.messages.at(-1).content, `Mail ${EMAIL} or [see] list [`);
});

agentTest('LangChain: a reply without ids, or without a stream, arrives once', async () => {
  for (const stream of [true, false]) {
    const model = new FakeModel((text) => (stream ? pieces(`Hi ${email(text)}`).map((content) => ({ content })) : { content: `Hi ${email(text)}` }), { stream });
    const { chunks } = await streamed(createAgent({ model, tools: [], middleware: [flareRedactMiddleware()] }), ask(EMAIL));
    const replies = chunks.filter((chunk) => AIMessage.isInstance(chunk) || AIMessageChunk.isInstance(chunk));
    assert.equal(replies.map((chunk) => chunk.content).join(''), `Hi ${EMAIL}`);
    assert.equal(new Set(replies.map((chunk) => chunk.id)).size, 1);
  }
});

agentTest('LangChain: streamEvents has real values', async () => {
  for (const version of ['v2', 'v3']) {
    const model = new FakeModel((text) => pieces(`Hi ${email(text)} [`).map((content) => ({ content, id: 'm' })), { stream: true });
    const agent = createAgent({ model, tools: [], middleware: [flareRedactMiddleware()] });
    let text = '';
    for await (const event of await agent.streamEvents(ask(EMAIL), { version })) {
      real(event.data ?? event.params);
      if (event.event === 'on_chat_model_stream') text += event.data.chunk.content;
      if (event.method === 'messages') text += event.params.data[0]?.delta?.text ?? event.params.data?.delta?.text ?? '';
    }
    assert.equal(text, `Hi ${EMAIL} [`, version);
    clean(model.wire);
  }
});

for (const strategy of ['toolStrategy', 'providerStrategy']) {
  agentTest(`LangChain: structured output through ${strategy} is checked on real values`, async () => {
    const schema = z.object({ contact: z.string().email(), note: z.string() });
    for (const stream of [false, true]) {
      const model = new FakeModel((text) => {
        const args = JSON.stringify({ contact: email(text), note: `card ${card(text)}` });
        if (strategy === 'providerStrategy') return stream ? pieces(args).map((content) => ({ content, id: 'm' })) : { content: args, id: 'm' };
        if (!stream) return { content: '', id: 'm', tool_calls: [{ name: model.toolName, args: JSON.parse(args), id: 'c' }] };
        return [{ index: 0, id: 'c', name: model.toolName, args: '' }, ...pieces(args).map((part) => ({ index: 0, args: part }))]
          .map((chunk) => ({ content: '', id: 'm', tool_call_chunks: [{ ...chunk, type: 'tool_call_chunk' }] }));
      }, { stream });
      const responseFormat = strategy === 'toolStrategy' ? toolStrategy(schema) : providerStrategy(schema);
      const agent = createAgent({ model, tools: [], responseFormat, middleware: [flareRedactMiddleware()] });
      const { final, chunks } = await streamed(agent, ask(`${EMAIL} ${CARD}`));
      assert.equal(model.seen.length, 1, 'no retry');
      assert.deepEqual(final.structuredResponse, { contact: EMAIL, note: `card ${CARD}` });
      real(final);
      real(chunks);
      clean(model.wire);
    }
  });
}

agentTest('LangChain: a structured output retry keeps placeholders out of the state', async () => {
  const model = new FakeModel((text, turn) => ({ content: '', tool_calls: [{ name: model.toolName, args: turn === 1 ? { contact: 1, of: email(text) } : { contact: email(text) }, id: `c${turn}` }] }));
  const agent = createAgent({ model, tools: [], responseFormat: toolStrategy(z.object({ contact: z.string().email() })), middleware: [flareRedactMiddleware()] });
  const result = await agent.invoke(ask(EMAIL));
  assert.equal(model.seen.length, 2);
  assert.deepEqual(result.structuredResponse, { contact: EMAIL });
  real(result);
  clean(model.wire);
});

agentTest('LangChain: parallel runs of one middleware do not mix', async () => {
  const model = new FakeModel(async (text) => {
    await new Promise((resolve) => setTimeout(resolve, Math.random() * 20));
    return pieces(`You are ${email(text)}`, 6).map((content) => ({ content, id: `m-${email(text)}` }));
  }, { stream: true });
  const agent = createAgent({ model, tools: [], middleware: [flareRedactMiddleware()] });
  await Promise.all(Array.from({ length: 12 }, async (_, i) => {
    const { chunks } = await streamed(agent, ask(`user${i}@example.com`));
    assert.equal(chunks.filter((chunk) => chunk.type === 'ai').map((chunk) => chunk.content).join(''), `You are user${i}@example.com`);
  }));
  assert.doesNotMatch(JSON.stringify(model.wire), /user\d+@/);
});

agentTest('LangChain: a model error reaches the caller', async () => {
  const error = Object.assign(new Error('overloaded'), { status: 529 });
  for (const stream of [false, true]) {
    const model = new FakeModel(() => { throw error; }, { stream });
    const agent = createAgent({ model, tools: [], middleware: [flareRedactMiddleware()] });
    // LangChain up to 1.3 puts an error of its own around it, whatever the middleware.
    await assert.rejects(streamed(agent, ask(EMAIL)), (caught) => caught === error || caught.cause === error);
  }
});

agentTest('LangChain: callbacks of the application see what the provider sees', async () => {
  const model = new FakeModel((text) => ({ content: `Hi ${email(text)}` }));
  const seen = [];
  const callbacks = [{ handleChatModelStart: (_llm, messages) => { seen.push(messages); }, handleLLMEnd: (output) => { seen.push(output.generations[0][0].message.content); } }];
  await createAgent({ model, tools: [], middleware: [flareRedactMiddleware()] }).invoke(ask(EMAIL), { callbacks });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(seen.length, 2);
  clean(seen);
});

// ---- Middleware after this one

agentTest('LangChain: what a later middleware adds is redacted, and hidden in the messages before it', async () => {
  const model = new FakeModel((text) => pieces(`Hello ${email(text)}`).map((content) => ({ content, id: 'm' })), { stream: true });
  let given;
  const adds = createMiddleware({
    name: 'adds',
    wrapModelCall: (request, handler) => {
      given = [request.systemMessage, ...request.messages];
      return handler({
        ...request,
        systemMessage: request.systemMessage.concat(` Write to ${EMAIL}.`),
        messages: [...request.messages, new HumanMessage(`password: tr0ub4dor, card ${CARD}`)],
      });
    },
  });
  const agent = createAgent({ model, tools: [], systemPrompt: `Bill ${EMAIL}`, middleware: [flareRedactMiddleware(), adds] });
  const { text, final } = await streamed(agent, ask(`I am ${EMAIL} and I set it to tr0ub4dor`));
  clean(given);
  // What was found in the added text stood in the first message too.
  const contents = model.seen[0].map((message) => message.content);
  assert.ok(!JSON.stringify(contents).includes('tr0ub4dor') && !JSON.stringify(contents).includes(EMAIL) && !JSON.stringify(contents).includes(CARD));
  assert.equal(text('m'), `Hello ${EMAIL}`);
  real(final);
});

agentTest('LangChain: a later middleware that asks the model itself', async () => {
  const model = new FakeModel((text) => {
    const { tools } = model.options.at(-1);
    const fields = tools?.length ? { content: '', tool_calls: [{ name: tools[0].function.name, args: { to: email(text), card: card(text) }, id: 'c' }] } : { content: `Hello ${email(text)}, ${card(text)}` };
    return new AIMessageChunk(fields);
  });
  const answers = [];
  const asks = createMiddleware({
    name: 'asks',
    wrapModelCall: async (request, handler) => {
      const input = [...request.messages, new HumanMessage(`card ${CARD}`)];
      answers.push((await request.model.invoke(input)).content);
      answers.push(...(await request.model.batch([input, input])).map((message) => message.content));
      answers.push((await request.model.withRetry({ stopAfterAttempt: 1 }).invoke(input)).content);
      let text = '';
      for await (const chunk of await request.model.stream(input)) text += chunk.content;
      answers.push(text);
      // Checked on real values, as an email address has to be one.
      answers.push(await request.model.withStructuredOutput(z.object({ to: z.string().email(), card: z.string() })).invoke(input));
      return handler(request);
    },
  });
  await createAgent({ model, tools: [], middleware: [flareRedactMiddleware(), asks] }).invoke(ask(`I am ${EMAIL}`));
  const hello = `Hello ${EMAIL}, ${CARD}`;
  assert.deepEqual(answers, [hello, hello, hello, hello, hello, { to: EMAIL, card: CARD }]);
  assert.equal(model.seen.length, 7);
  clean(model.wire);
});

agentTest('LangChain: the tool selector asks with placeholders, also a model of its own', async () => {
  const other = tool(async () => 'ok', { name: 'other', description: 'Something else', schema: z.object({}) });
  for (const own of [false, true]) {
    const calls = [];
    const select = () => new AIMessageChunk({ content: '', tool_calls: [{ name: selector.toolName, args: { tools: ['lookup'] }, id: 's' }] });
    const selector = new FakeModel(select);
    const model = new FakeModel((text, turn) => {
      const turns = own ? turn : turn - Math.ceil(turn / 2);
      if (!own && turn % 2) return new AIMessageChunk({ content: '', tool_calls: [{ name: model.toolName, args: { tools: ['lookup'] }, id: 's' }] });
      return turns === 1 ? { content: '', tool_calls: [{ name: 'lookup', args: { to: email(text) }, id: 'c' }] } : { content: `Done ${email(text)}` };
    });
    const middleware = [flareRedactMiddleware(), llmToolSelectorMiddleware({ maxTools: 1, ...(own && { model: selector }) })];
    const result = await createAgent({ model, tools: [lookup(calls), other], middleware }).invoke(ask(`I am ${EMAIL}`));
    assert.equal(result.messages.at(-1).content, `Done ${EMAIL}`);
    assert.deepEqual(calls, [{ to: EMAIL }]);
    assert.equal(selector.seen.length, own ? 2 : 0);
    clean([model.wire, selector.wire]);
  }
});

agentTest('LangChain: a middleware that swaps the model, after this one and before it', async () => {
  const schema = z.object({ contact: z.string().email() });
  for (const [position, middleware] of [['after', (swap) => [flareRedactMiddleware(), swap]], ['before', (swap) => [swap, flareRedactMiddleware()]]]) {
    const primary = new FakeModel(() => { throw new Error('down'); }, { stream: true });
    const fallback = new FakeModel((text) => pieces(`Hello ${email(text)}`).map((content) => ({ content, id: 'm' })), { stream: true });
    const agent = createAgent({ model: primary, tools: [], systemPrompt: `Bill ${EMAIL}`, middleware: middleware(modelFallbackMiddleware(fallback)) });
    const { text, final } = await streamed(agent, ask(`I am ${EMAIL}, card ${CARD}`));
    assert.equal(text('m'), `Hello ${EMAIL}`, position);
    real(final);
    clean([primary.wire, fallback.wire]);
  }
  // Before this one, structured output of the swapped model is checked on real values too.
  const primary = new FakeModel(() => { throw new Error('down'); });
  const fallback = new FakeModel((text) => ({ content: '', tool_calls: [{ name: fallback.toolName, args: { contact: email(text) }, id: 'c' }] }));
  const agent = createAgent({ model: primary, tools: [], responseFormat: toolStrategy(schema), middleware: [modelFallbackMiddleware(fallback), flareRedactMiddleware()] });
  assert.deepEqual((await agent.invoke(ask(EMAIL))).structuredResponse, { contact: EMAIL });
  assert.equal(fallback.seen.length, 1);
});

// ---- What the provider packages send

function server(reply) {
  const bodies = [];
  const fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    bodies.push(body);
    const answer = reply(body, bodies.length);
    if (!Array.isArray(answer)) return new Response(JSON.stringify(answer), { headers: { 'content-type': 'application/json' } });
    const events = answer.map((event) => (typeof event === 'string' ? `data: ${event}\n\n` : `${event.type ? `event: ${event.type}\n` : ''}data: ${JSON.stringify(event)}\n\n`));
    return new Response(events.join(''), { headers: { 'content-type': 'text/event-stream' } });
  };
  return { bodies, fetch };
}

const sender = (calls) => tool(async (args) => { calls.push(args); return `sent to ${args.to}`; }, { name: 'send', description: 'send', schema: z.object({ to: z.string().email() }) });
const run = async (agent, input, stream) => (stream ? streamed(agent, input) : { final: await agent.invoke(input), chunks: [] });

const thought = (p) => `The user wants a mail to ${p}, see [`;
const SIGNATURE = 'EqQBCkgIsigned==';
function anthropicReply(body, turn) {
  const p = email(body);
  const usage = { input_tokens: 1, output_tokens: 1 };
  const blocks = turn % 2
    ? [{ type: 'thinking', thinking: thought(p), signature: SIGNATURE }, { type: 'text', text: `Writing to ${p}` }, { type: 'tool_use', id: `toolu_${turn}`, name: 'send', input: { to: p } }]
    : [{ type: 'text', text: `Sent to ${p}` }];
  const stop_reason = turn % 2 ? 'tool_use' : 'end_turn';
  const message = { id: `msg_${turn}`, type: 'message', role: 'assistant', model: 'claude', usage };
  if (!body.stream) return { ...message, content: blocks, stop_reason };
  return [
    { type: 'message_start', message: { ...message, content: [], stop_reason: null } },
    ...blocks.flatMap((block, index) => {
      const delta = (fields) => ({ type: 'content_block_delta', index, delta: fields });
      const [start, deltas] = {
        thinking: () => [{ type: 'thinking', thinking: '', signature: '' }, [...pieces(block.thinking).map((text) => delta({ type: 'thinking_delta', thinking: text })), delta({ type: 'signature_delta', signature: block.signature })]],
        text: () => [{ type: 'text', text: '' }, pieces(block.text).map((text) => delta({ type: 'text_delta', text }))],
        tool_use: () => [{ ...block, input: {} }, pieces(JSON.stringify(block.input)).map((partial_json) => delta({ type: 'input_json_delta', partial_json }))],
      }[block.type]();
      return [{ type: 'content_block_start', index, content_block: start }, ...deltas, { type: 'content_block_stop', index }];
    }),
    { type: 'message_delta', delta: { stop_reason }, usage },
    { type: 'message_stop' },
  ];
}

test('LangChain with Anthropic: signed thinking goes back exactly as signed', needs(anthropic, '@langchain/anthropic'), async () => {
  for (const stream of [false, true]) {
    const calls = [];
    const { bodies, fetch } = server(anthropicReply);
    const model = new anthropic.ChatAnthropic({ model: 'claude-sonnet-4-5', apiKey: 'test', maxRetries: 0, clientOptions: { fetch }, thinking: { type: 'enabled', budget_tokens: 1024 }, maxTokens: 2048 });
    // Every agent has a middleware with a key of its own, as in another process.
    const make = () => createAgent({ model, tools: [sender(calls)], systemPrompt: `You bill ${EMAIL}`, middleware: [flareRedactMiddleware()] });
    const question = new HumanMessage({ content: [{ type: 'text', text: `Mail ${EMAIL}` }, { type: 'image_url', image_url: { url: `data:image/png;base64,${PNG}` } }] });
    const { final, chunks } = await run(make(), { messages: [question] }, stream);
    clean(bodies);
    real([final, chunks]);
    assert.deepEqual(calls, [{ to: EMAIL }]);
    assert.equal(bodies[0].messages[0].content[1].source.data, PNG);

    const signed = { type: 'thinking', thinking: thought(email(bodies[0])), signature: SIGNATURE };
    assert.deepEqual(bodies[1].messages[1].content[0], signed);
    assert.deepEqual(bodies[1].messages[1].content.at(-1), { type: 'tool_use', id: 'toolu_1', name: 'send', input: { to: email(bodies[0]) } });
    const [, ai] = final.messages;
    assert.deepEqual([ai.content[0].thinking, ai.content[0].signature, ai.content[1].text], [signed.thinking, SIGNATURE, `Writing to ${EMAIL}`]);
    assert.equal(final.messages.at(-1).text, `Sent to ${EMAIL}`);

    // The state read back from a store, and a client that joined the chunks.
    const stored = mapStoredMessagesToChatMessages(JSON.parse(JSON.stringify(mapChatMessagesToStoredMessages(final.messages))));
    const histories = [stored];
    if (stream) histories.push([question, chunks.filter((chunk) => chunk.id === 'msg_1').reduce((a, b) => a.concat(b)), final.messages[2]]);
    for (const history of histories) {
      const from = bodies.length;
      await make().invoke({ messages: [...history, new HumanMessage('again')] });
      assert.deepEqual(bodies[from].messages[1].content[0], signed);
      clean(bodies);
    }
  }
});

test('LangChain with Anthropic: the model as a string, and standard content blocks', needs(anthropic, '@langchain/anthropic'), async (t) => {
  const { fetch: original, process: { env } } = globalThis;
  const key = env.ANTHROPIC_API_KEY;
  t.after(() => {
    globalThis.fetch = original;
    if (key === undefined) delete env.ANTHROPIC_API_KEY;
    else env.ANTHROPIC_API_KEY = key;
  });
  env.ANTHROPIC_API_KEY = 'test';
  for (const stream of [false, true]) {
    for (const model of ['anthropic:claude-sonnet-4-5', new anthropic.ChatAnthropic({ model: 'claude-sonnet-4-5', apiKey: 'test', maxRetries: 0, outputVersion: 'v1', clientOptions: { fetch: (...args) => globalThis.fetch(...args) } })]) {
      const calls = [];
      const { bodies, fetch } = server(anthropicReply);
      globalThis.fetch = fetch;
      const { final, chunks } = await run(createAgent({ model, tools: [sender(calls)], middleware: [flareRedactMiddleware()] }), ask(`Mail ${EMAIL}`), stream);
      assert.equal(bodies.length, 2);
      clean(bodies);
      real([final, chunks]);
      assert.deepEqual(calls, [{ to: EMAIL }]);
      const sent = bodies[1].messages[1].content;
      assert.deepEqual(sent.find((block) => block.type === 'thinking'), { type: 'thinking', thinking: thought(email(bodies[0])), signature: SIGNATURE });
      // Streamed standard blocks go back with the input as JSON text, also without this middleware.
      const { input } = sent.find((block) => block.type === 'tool_use');
      assert.deepEqual(typeof input === 'string' ? JSON.parse(input) : input, { to: email(bodies[0]) });
      assert.equal(final.messages.at(-1).text, `Sent to ${EMAIL}`);
    }
  }
});

test('LangChain with OpenAI Chat Completions', needs(openai, '@langchain/openai'), async () => {
  for (const stream of [false, true]) {
    const calls = [];
    const { bodies, fetch } = server((body, turn) => {
      const args = JSON.stringify({ to: email(body) });
      const text = `Sent to ${email(body)} [`;
      const usage = { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 };
      const base = { id: `chatcmpl-${turn}`, model: 'gpt' };
      const call = (fields, part) => ({ ...fields, function: { ...(fields.id && { name: 'send' }), arguments: part } });
      if (!body.stream) {
        const message = turn === 1 ? { role: 'assistant', content: null, tool_calls: [call({ id: 'call_1', type: 'function' }, args)] } : { role: 'assistant', content: text };
        return { ...base, object: 'chat.completion', choices: [{ index: 0, message, finish_reason: turn === 1 ? 'tool_calls' : 'stop' }], usage };
      }
      const chunk = (delta, finish_reason = null) => ({ ...base, object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason }] });
      const deltas = turn === 1
        ? [call({ index: 0, id: 'call_1', type: 'function' }, ''), ...pieces(args).map((part) => call({ index: 0 }, part))].map((part) => ({ tool_calls: [part] }))
        : pieces(text).map((content) => ({ content }));
      return [chunk({ role: 'assistant', content: '' }), ...deltas.map((delta) => chunk(delta)), chunk({}, turn === 1 ? 'tool_calls' : 'stop'), { ...base, object: 'chat.completion.chunk', choices: [], usage }, '[DONE]'];
    });
    const model = new openai.ChatOpenAI({ model: 'gpt-4o', apiKey: 'test', maxRetries: 0, configuration: { fetch } });
    const { final, chunks, text } = await run(createAgent({ model, tools: [sender(calls)], middleware: [flareRedactMiddleware()] }), ask(`Mail ${EMAIL}`), stream);
    clean(bodies);
    real([final, chunks]);
    assert.deepEqual(calls, [{ to: EMAIL }]);
    assert.deepEqual(bodies[1].messages[1].tool_calls[0], { id: 'call_1', type: 'function', function: { name: 'send', arguments: JSON.stringify({ to: email(bodies[0]) }) } });
    assert.equal(final.messages.at(-1).content, `Sent to ${EMAIL} [`);
    if (stream) assert.equal(text('chatcmpl-2'), `Sent to ${EMAIL} [`);
  }
});

test('LangChain with OpenAI Responses: the output items kept in the metadata are covered', needs(openai, '@langchain/openai'), async () => {
  for (const encrypted_content of [undefined, 'gAAAAencrypted==']) {
    for (const stream of [false, true]) {
      const calls = [];
      const { bodies, fetch } = server((body, turn) => {
        const p = email(body);
        const args = JSON.stringify({ to: p });
        const output = turn === 1
          ? [{ type: 'reasoning', id: 'rs_1', summary: [{ type: 'summary_text', text: `Mail ${p}` }], ...(encrypted_content && { encrypted_content }) }, { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'send', arguments: args, status: 'completed' }]
          : [{ type: 'message', id: 'msg_2', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: `Sent to ${p}`, annotations: [] }] }];
        const response = { id: `resp_${turn}`, object: 'response', created_at: 1, status: 'completed', model: 'gpt-5', output, usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2, input_tokens_details: {}, output_tokens_details: {} } };
        if (!body.stream) return response;
        const added = (output_index, item) => ({ type: 'response.output_item.added', output_index, item });
        const done = (output_index) => ({ type: 'response.output_item.done', output_index, item: output[output_index] });
        return [
          { type: 'response.created', response: { ...response, status: 'in_progress', output: [] } },
          ...(turn === 1
            ? [added(0, { ...output[0], summary: [] }), ...pieces(`Mail ${p}`).map((delta) => ({ type: 'response.reasoning_summary_text.delta', item_id: 'rs_1', output_index: 0, summary_index: 0, delta })), done(0),
              added(1, { ...output[1], arguments: '' }), ...pieces(args).map((delta) => ({ type: 'response.function_call_arguments.delta', item_id: 'fc_1', output_index: 1, delta })), done(1)]
            : [added(0, { ...output[0], content: [] }), ...pieces(`Sent to ${p}`).map((delta) => ({ type: 'response.output_text.delta', item_id: 'msg_2', output_index: 0, content_index: 0, delta })), done(0)]),
          { type: 'response.completed', response },
        ];
      });
      const model = new openai.ChatOpenAI({ model: 'gpt-5', apiKey: 'test', maxRetries: 0, useResponsesApi: true, configuration: { fetch } });
      const make = () => createAgent({ model, tools: [sender(calls)], middleware: [flareRedactMiddleware()] });
      const { final, chunks } = await run(make(), ask(`Mail ${EMAIL}`), stream);
      clean(bodies);
      real([final, chunks]);
      assert.deepEqual(calls, [{ to: EMAIL }]);
      const items = Object.fromEntries(bodies[1].input.map((item) => [item.type ?? 'message', item]));
      assert.deepEqual([items.function_call.id, items.function_call.arguments], ['fc_1', JSON.stringify({ to: email(bodies[0]) })]);
      assert.deepEqual([items.reasoning.summary[0].text, items.reasoning.encrypted_content], [`Mail ${email(bodies[0])}`, encrypted_content]);
      assert.equal(final.messages.at(-1).text, `Sent to ${EMAIL}`);
      if (stream) assert.equal(chunks.filter((chunk) => chunk.type === 'ai').map((chunk) => chunk.text).join(''), `Sent to ${EMAIL}`);
      await make().invoke({ messages: [...final.messages, new HumanMessage('again')] });
      clean(bodies);
    }
  }
});

test('LangChain with Google: a thought signature goes back', needs(google, '@langchain/google-genai'), async (t) => {
  const { fetch: original } = globalThis;
  t.after(() => { globalThis.fetch = original; });
  for (const stream of [false, true]) {
    const calls = [];
    const wrap = (parts) => ({ candidates: [{ index: 0, content: { role: 'model', parts }, finishReason: 'STOP' }], usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1, totalTokenCount: 2 } });
    const { bodies, fetch } = server((body, turn) => {
      if (turn === 1) {
        const part = { functionCall: { name: 'send', args: { to: email(body) } }, thoughtSignature: 'c2lnbmVk' };
        return stream ? [wrap([part])] : wrap([part]);
      }
      const text = `Sent to ${email(body)}`;
      return stream ? pieces(text).map((part) => wrap([{ text: part }])) : wrap([{ text }]);
    });
    globalThis.fetch = fetch;
    const model = new google.ChatGoogleGenerativeAI({ model: 'gemini-2.5-flash', apiKey: 'test', maxRetries: 0, streaming: stream });
    const { final, chunks } = await run(createAgent({ model, tools: [sender(calls)], middleware: [flareRedactMiddleware()] }), ask(`Mail ${EMAIL}`), stream);
    clean(bodies);
    real([final, chunks]);
    assert.deepEqual(calls, [{ to: EMAIL }]);
    assert.equal(final.messages.at(-1).text, `Sent to ${EMAIL}`);
    assert.ok(JSON.stringify(bodies[1]).includes('c2lnbmVk'));
  }
});
