"""The LangChain middleware, run inside real agents with a scripted model.

Skipped where LangChain is not installed: the package itself has no
dependencies. CI has a job that installs it.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
import sys
import unittest
from typing import Any, List
from unittest import mock

try:
    from langchain.agents import create_agent
    from langchain.agents.middleware import AgentMiddleware
    from langchain.agents.structured_output import ProviderStrategy, ToolStrategy
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, SystemMessage, ToolMessage
    from langchain_core.outputs import ChatGeneration, ChatGenerationChunk, ChatResult
    from pydantic import BaseModel, Field

    from flare_redact.langchain import FlareRedactMiddleware
except ImportError:
    raise unittest.SkipTest("langchain is not installed") from None

EMAIL = "ada@example.com"
PASSWORD = "hunter2xyz"
PH = re.compile(r"\[FR_[A-Z_]+_[0-9a-f]{24}\]")


class ScriptedModel(BaseChatModel):
    """Answers with a script and keeps every message list it was sent."""

    script: List[Any]
    seen: List[Any] = Field(default_factory=list)
    settings: List[Any] = Field(default_factory=list)
    streams: bool = False

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self.bind(**{key: value for key, value in kwargs.items() if key in ("user", "seed")})

    def _answer(self, messages: Any, kwargs: Any) -> Any:
        self.seen.append(messages)
        self.settings.append(kwargs)
        step = self.script[len(self.seen) - 1]
        out = step(messages) if callable(step) else step
        if isinstance(out, Exception):
            raise out
        return out

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any) -> ChatResult:
        out = self._answer(messages, kwargs)
        if isinstance(out, list):
            whole = out[0]
            for chunk in out[1:]:
                whole += chunk
            out = AIMessage(content=whole.content, tool_calls=whole.tool_calls, additional_kwargs=whole.additional_kwargs)
        return ChatResult(generations=[ChatGeneration(message=out)])


class StreamingModel(ScriptedModel):
    def _stream(self, messages: Any, stop: Any = None, run_manager: Any = None, **kwargs: Any) -> Any:
        out = self._answer(messages, kwargs)
        for message in out if isinstance(out, list) else [AIMessageChunk(**{**out.__dict__, "type": "AIMessageChunk"})]:
            chunk = ChatGenerationChunk(message=message)
            if run_manager:
                run_manager.on_llm_new_token(chunk.text, chunk=chunk)
            yield chunk


def token(messages: Any, detector: str = "EMAIL") -> str:
    """The placeholder the model was given."""
    return next(ph for ph in PH.findall(sent(messages)) if ph.startswith("[FR_" + detector))


def sent(messages: Any) -> str:
    return json.dumps([message.model_dump() for message in messages], default=str, ensure_ascii=False)


def agent_for(model: Any, tools: Any = (), **kwargs: Any) -> Any:
    options = kwargs.pop("options", {"enable": ["pii"]})
    return create_agent(model, list(tools), middleware=[FlareRedactMiddleware(**options)], **kwargs)


def ask(text: str) -> Any:
    return {"messages": [HumanMessage(text)]}


class AgentTest(unittest.TestCase):
    def assertHidden(self, model: Any, *values: str) -> None:
        self.assertTrue(model.seen)
        for messages in model.seen:
            for value in values:
                self.assertNotIn(value, sent(messages))

    def test_model_gets_placeholders_and_caller_gets_values(self) -> None:
        model = ScriptedModel(script=[lambda m: AIMessage(f"I will write to {token(m)}.")])
        agent = agent_for(model, system_prompt="The admin is root@example.com")
        question = HumanMessage(f"Write to {EMAIL}", id="q1", name="ada")
        out = agent.invoke({"messages": [question]})
        self.assertHidden(model, EMAIL, "root@example.com")
        self.assertEqual(model.seen[0][1].id, "q1")
        self.assertEqual(out["messages"][0].content, f"Write to {EMAIL}")
        self.assertEqual(question.content, f"Write to {EMAIL}")
        self.assertIn(out["messages"][-1].content, (f"I will write to {EMAIL}.", "I will write to root@example.com."))

    def test_tools_run_with_real_values_and_results_are_hidden(self) -> None:
        got = []

        def send_email(to: str, body: str) -> str:
            """Send an email."""
            got.append((to, body))
            return json.dumps({"sent": True, "cc": "grace@example.org", "note": "done\ngrace@example.org"})

        def call(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[
                {"name": "send_email", "args": {"to": token(messages), "body": f"Hi {token(messages)}"}, "id": "c1"},
            ])

        model = ScriptedModel(script=[call, lambda m: AIMessage("Sent to " + " and ".join(sorted(set(PH.findall(m[-1].content)))))])
        out = agent_for(model, [send_email]).invoke(ask(f"Write to {EMAIL}"))
        self.assertEqual(got, [(EMAIL, f"Hi {EMAIL}")])
        self.assertHidden(model, EMAIL, "grace@example.org")
        self.assertEqual(model.seen[1][-1].tool_call_id, "c1")
        self.assertEqual(out["messages"][1].tool_calls[0]["args"]["to"], EMAIL)
        self.assertEqual(out["messages"][-1].content, "Sent to grace@example.org")
        # The earlier call goes back with the placeholders the model wrote.
        self.assertEqual(model.seen[1][1].tool_calls[0]["args"]["to"], token(model.seen[0]))

    def test_a_password_repeated_without_context_stays_hidden(self) -> None:
        model = ScriptedModel(script=[
            lambda m: AIMessage(f"Done, I set it to {token(m, 'GENERIC')}."),
            AIMessage("You are welcome."),
        ])
        agent = agent_for(model, options={})
        first = agent.invoke(ask(f"my password: {PASSWORD}, deploy it"))
        self.assertEqual(first["messages"][-1].content, f"Done, I set it to {PASSWORD}.")
        agent.invoke({"messages": [*first["messages"], HumanMessage("thanks")]})
        self.assertHidden(model, PASSWORD)

    def test_a_value_found_late_is_hidden_in_earlier_messages(self) -> None:
        model = ScriptedModel(script=[AIMessage("ok")])
        agent_for(model, options={}, system_prompt=f"Rotate {PASSWORD} today").invoke(ask(f"password: {PASSWORD}"))
        self.assertHidden(model, PASSWORD)

    def test_placeholders_stay_the_same_across_turns(self) -> None:
        model = ScriptedModel(script=[AIMessage("one"), AIMessage("two")])
        agent = agent_for(model)
        first = agent.invoke(ask(f"I am {EMAIL}"))
        agent.invoke({"messages": [*first["messages"], HumanMessage("and bob@example.com")]})
        self.assertEqual(model.seen[0][0].content, model.seen[1][0].content)

    def test_a_long_history_is_scanned_once(self) -> None:
        middleware = FlareRedactMiddleware(enable=["pii"])
        model = ScriptedModel(script=[AIMessage("ok")] * 3)
        agent = create_agent(model, [], middleware=[middleware])
        history = [HumanMessage(f"Mail {i}: user{i}@example.com, password: hunter{i}xyz") for i in range(50)]
        agent.invoke({"messages": history})
        with mock.patch("flare_redact.vault.scan_string", side_effect=AssertionError("scanned again")):
            agent.invoke({"messages": history})
        self.assertEqual(sent(model.seen[0]).count("[FR_"), 100)
        self.assertEqual([m.content for m in model.seen[0]], [m.content for m in model.seen[1]])
        # What is kept names no value and no text.
        self.assertNotIn("example.com", repr(middleware._cache._spans))
        self.assertNotIn("hunter1xyz", repr(middleware._cache._spans))

    def test_structured_output_is_checked_with_the_real_values(self) -> None:
        class Contact(BaseModel):
            email: str = Field(pattern=r"^[a-z]+@example\.com$")

        def call(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[{"name": "Contact", "args": {"email": token(messages)}, "id": "c1"}])

        for strategy, answer in (
            (ToolStrategy(Contact), call),
            (ProviderStrategy(Contact), lambda m: AIMessage(json.dumps({"email": token(m)}))),
        ):
            model = ScriptedModel(script=[answer])
            out = agent_for(model, response_format=strategy).invoke(ask(f"The contact is {EMAIL}"))
            self.assertEqual(out["structured_response"], Contact(email=EMAIL))
            self.assertEqual(len(model.seen), 1)
            self.assertHidden(model, EMAIL)

    def test_middleware_after_it_in_the_list(self) -> None:
        other = ScriptedModel(script=[lambda m: AIMessage(f"Wrote to {token(m)}")])
        calls = []

        class Inner(AgentMiddleware):
            def wrap_model_call(self, request: Any, handler: Any) -> Any:
                calls.append(sent(request.messages))
                # Asks the agent's model something of its own, with a value nobody has seen yet.
                reply = request.model.invoke([{"role": "system", "content": "Pick for grace@example.org"}, *request.messages])
                calls.append(reply.content)
                quoted = HumanMessage(f"Earlier: {request.messages[0].content} My password: {PASSWORD}")
                return handler(request.override(messages=[*request.messages, quoted]))

        class Fallback(AgentMiddleware):
            def wrap_model_call(self, request: Any, handler: Any) -> Any:
                try:
                    return handler(request)
                except RuntimeError:
                    return handler(request.override(model=other))

        question = f"Write to {EMAIL}, I used {PASSWORD} before."
        model = ScriptedModel(script=[lambda m: AIMessage(f"Pick {PH.findall(sent(m))[0]}"), lambda m: AIMessage(f"Wrote to {token(m)}")])
        out = create_agent(model, [], middleware=[FlareRedactMiddleware(), Inner()]).invoke(ask(question))
        self.assertHidden(model, EMAIL, "grace@example.org")
        self.assertNotIn(EMAIL, calls[0])
        self.assertEqual(calls[1], "Pick grace@example.org")
        # The password is known only from the text added later, and hidden in the first message too.
        self.assertNotIn(PASSWORD, sent(model.seen[1]))
        self.assertIn(token(model.seen[1][:1]), model.seen[1][1].content)
        self.assertEqual(out["messages"][-1].content, f"Wrote to {EMAIL}")

        model = ScriptedModel(script=[RuntimeError("down")])
        out = create_agent(model, [], middleware=[FlareRedactMiddleware(), Fallback()]).invoke(ask(question))
        self.assertHidden(model, EMAIL)
        self.assertHidden(other, EMAIL)
        self.assertEqual(out["messages"][-1].content, f"Wrote to {EMAIL}")

    def test_text_edited_in_place_later_is_redacted(self) -> None:
        class Editor(AgentMiddleware):
            def wrap_model_call(self, request: Any, handler: Any) -> Any:
                request.messages[0].content.append({"type": "text", "text": f"My password: {PASSWORD}"})
                request.messages[1].content += " from grace@example.org"
                return handler(request)

        model = ScriptedModel(script=[lambda m: AIMessage(f"Wrote to {token(m)}")])
        history = [HumanMessage([{"type": "text", "text": f"I am {EMAIL}, I used {PASSWORD}"}]), HumanMessage("Hello")]
        out = create_agent(model, [], middleware=[FlareRedactMiddleware(), Editor()]).invoke({"messages": history})
        self.assertHidden(model, EMAIL, PASSWORD, "grace@example.org")
        self.assertEqual(model.seen[0][0].content[0]["text"], f"I am {token(model.seen[0])}, I used {token(model.seen[0], 'GENERIC_ASSIGNMENT')}")
        self.assertEqual(out["messages"][-1].content, f"Wrote to {EMAIL}")
        self.assertEqual(len(history[0].content), 1)

    def test_every_way_to_ask_the_model_is_covered(self) -> None:
        from langchain_core.output_parsers import StrOutputParser
        from langchain_core.prompts import ChatPromptTemplate

        prompt = ChatPromptTemplate.from_messages([("human", "{text}")])
        question = [HumanMessage("ask grace@example.org")]

        async def last(chunks: Any) -> str:
            return "".join([chunk.content async for chunk in chunks])

        ways = {
            "stream": lambda m: "".join(chunk.content for chunk in m.stream(question)),
            "batch": lambda m: m.batch([question])[0].content,
            "generate": lambda m: m.generate([question]).generations[0][0].text,
            "copy": lambda m: m.model_copy().invoke(question).content,
            "bind": lambda m: m.bind(seed=1).with_config(tags=["x"]).with_retry().invoke(question).content,
            "pipe": lambda m: (m | StrOutputParser()).invoke(question),
            "chain": lambda m: (prompt | m | StrOutputParser()).invoke({"text": "ask grace@example.org"}),
            "chain stream": lambda m: "".join((prompt | m | StrOutputParser()).stream({"text": "ask grace@example.org"})),
            "sequence": lambda m: (m.bind(seed=1).bound | StrOutputParser()).invoke(question),
            "ainvoke": lambda m: asyncio.run(m.ainvoke(question)).content,
            "astream": lambda m: asyncio.run(last(m.astream(question))),
        }
        answers = {}

        class Inner(AgentMiddleware):
            def wrap_model_call(self, request: Any, handler: Any) -> Any:
                for name, way in ways.items():
                    answers[name] = way(request.model)
                return handler(request)

        for kind in (ScriptedModel, StreamingModel):
            def answer(messages: Any, kind: Any = kind) -> Any:
                text = f"To {token(messages)}."
                return AIMessage(text) if kind is ScriptedModel else [AIMessageChunk(part) for part in split(text, 9)]

            model = kind(script=[answer] * len(ways) + [AIMessage("ok") if kind is ScriptedModel else [AIMessageChunk("ok")]])
            create_agent(model, [], middleware=[FlareRedactMiddleware(), Inner()]).invoke(ask("hi"))
            self.assertEqual(len(model.seen), len(ways) + 1)
            self.assertHidden(model, "grace@example.org")
            self.assertEqual(answers, dict.fromkeys(ways, "To grace@example.org."))

    def test_member_names_in_tool_arguments(self) -> None:
        got = []

        def set_quota(quota: dict) -> str:
            """Set quotas."""
            got.append(quota)
            return "done"

        def call(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[{"name": "set_quota", "args": {"quota": {token(messages): 5}}, "id": "c1"}])

        model = ScriptedModel(script=[call, AIMessage("ok")])
        out = agent_for(model, [set_quota]).invoke(ask(f"Give {EMAIL} 5"))
        self.assertEqual(got, [{EMAIL: 5}])
        self.assertEqual(out["messages"][1].tool_calls[0]["args"], {"quota": {EMAIL: 5}})
        self.assertHidden(model, EMAIL)
        self.assertEqual(list(model.seen[1][1].tool_calls[0]["args"]["quota"].values()), [5])

    def test_text_in_unusual_places(self) -> None:
        call = AIMessage("", tool_calls=[{"name": "t", "args": {}, "id": "c1"}])
        for message in (
            HumanMessage([{"type": "file", "url": "https://x.test/a.txt", "mime_type": "text/plain", "filename": f"{EMAIL}.txt"}]),
            HumanMessage([{"type": "text-plain", "url": "https://x.test/a", "mime_type": "text/plain", "text": f"mail {EMAIL}"}]),
            HumanMessage([{"type": "document", "title": EMAIL, "source": {"type": "content", "content": [{"type": "text", "text": EMAIL}]}}]),
            HumanMessage("hi", additional_kwargs={"name": EMAIL}),
            HumanMessage([{"type": "non_standard", "value": {"type": "x", "data": EMAIL, "name": EMAIL, "id": EMAIL}}]),
            ToolMessage([{"type": "json", "data": {EMAIL: EMAIL}, "name": EMAIL, "id": EMAIL}], tool_call_id="c1"),
            ToolMessage([{"type": "text", "text": f"data:mail {EMAIL};base64,AAAA"}], tool_call_id="c1"),
        ):
            with self.subTest(message=message):
                model = ScriptedModel(script=[AIMessage("ok")])
                agent_for(model).invoke({"messages": [HumanMessage("hi"), call, message] if message.type == "tool" else [message]})
                self.assertHidden(model, EMAIL)

    def test_message_shapes(self) -> None:
        signature = "c2lnbmF0dXJl" * 8
        thinking = {"type": "thinking", "thinking": f"The user is {EMAIL}", "signature": signature}
        history = [
            HumanMessage([
                {"type": "text", "text": f"I am {EMAIL}", "cache_control": {"type": "ephemeral"}},
                {"type": "image_url", "image_url": {"url": "https://x.test/a.png?token=abcdefabcdefabcdef"}},
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"cv of {EMAIL}"}},
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0x"}},
                f"again {EMAIL}",
            ]),
            AIMessage(
                [
                    thinking,
                    {"type": "reasoning", "reasoning": f"unsigned {EMAIL}"},
                    {"type": "text", "text": f"Hello {EMAIL}", "extras": {"signature": signature}},
                    {"type": "tool_use", "id": "t1", "name": "login", "input": {"password": "Tr0ub4dor", "who": EMAIL}},
                ],
                tool_calls=[{"name": "login", "args": {"password": "Tr0ub4dor", "who": EMAIL}, "id": "t1"}],
                additional_kwargs={
                    "reasoning_content": f"thinking of {EMAIL}",
                    "tool_calls": [{"id": "t1", "type": "function", "function": {
                        "name": "login", "arguments": json.dumps({"password": "Tr0ub4dor", "who": EMAIL})}}],
                },
            ),
            ToolMessage([{"type": "text", "text": f"welcome {EMAIL}"}], tool_call_id="t1", artifact={"raw": EMAIL}),
        ]
        for number, message in enumerate(history):
            message.id = f"m{number}"  # LangGraph gives an id to a message without one
        before = sent(history)
        model = ScriptedModel(script=[AIMessage("ok")])
        agent_for(model).invoke({"messages": history})
        self.assertEqual(sent(history), before)
        human, ai, tool = model.seen[0]
        self.assertNotIn(EMAIL, sent([human]))
        self.assertEqual(human.content[0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(human.content[1], history[0].content[1])
        self.assertEqual(human.content[3], history[0].content[3])
        self.assertEqual(ai.content[0], thinking)  # signed: sent back as it was written
        self.assertEqual(ai.content[2]["extras"], {"signature": signature})
        rest = sent([ai.model_copy(update={"content": ai.content[1:]})])
        self.assertNotIn(EMAIL, rest)
        self.assertNotIn("Tr0ub4dor", rest)
        self.assertEqual(json.loads(ai.additional_kwargs["tool_calls"][0]["function"]["arguments"]), ai.tool_calls[0]["args"])
        self.assertNotIn(EMAIL, str(tool.content))

    def test_reasoning_keeps_its_placeholders(self) -> None:
        def answer(messages: Any) -> AIMessage:
            return AIMessage([
                {"type": "thinking", "thinking": f"It is {token(messages)}", "signature": "abc"},
                {"type": "text", "text": f"Hi {token(messages)}"},
            ])

        model = ScriptedModel(script=[answer, AIMessage("ok")])
        agent = agent_for(model)
        first = agent.invoke(ask(f"I am {EMAIL}"))
        thought, text = first["messages"][-1].content
        self.assertRegex(thought["thinking"], PH)
        self.assertEqual(text["text"], f"Hi {EMAIL}")
        agent.invoke({"messages": [*first["messages"], HumanMessage("more")]})
        self.assertEqual(model.seen[1][1].content[0], thought)
        self.assertHidden(model, EMAIL)

    def test_model_settings(self) -> None:
        from langchain.agents.middleware import wrap_model_call

        @wrap_model_call
        def add_user(request: Any, handler: Any) -> Any:
            return handler(request.override(model_settings={"user": EMAIL, "safety_identifier": EMAIL, "seed": 7}))

        model = ScriptedModel(script=[AIMessage("ok")])
        create_agent(model, [], middleware=[add_user, FlareRedactMiddleware(enable=["pii"])]).invoke(ask("hi"))
        self.assertRegex(model.settings[0]["user"], PH)
        self.assertEqual(model.settings[0].get("safety_identifier", model.settings[0]["user"]), model.settings[0]["user"])
        self.assertEqual(model.settings[0]["seed"], 7)

    def test_nothing_to_hide_passes_through(self) -> None:
        model = ScriptedModel(script=[AIMessage("hello")])
        self.assertEqual(agent_for(model).invoke(ask("hi"))["messages"][-1].content, "hello")

    def test_model_error_is_unchanged_and_wrong_options_fail_early(self) -> None:
        error = RuntimeError("model down")
        with self.assertRaises(RuntimeError) as caught:
            agent_for(ScriptedModel(script=[error])).invoke(ask(f"I am {EMAIL}"))
        self.assertIs(caught.exception, error)
        with self.assertRaises(TypeError):
            FlareRedactMiddleware(placeholder_key="")

    def test_parallel_runs_do_not_share_values(self) -> None:
        def answer(messages: Any) -> AIMessage:
            return AIMessage(f"you are {token(messages)}")

        model = ScriptedModel(script=[answer] * 20)
        middleware = FlareRedactMiddleware(enable=["pii"])
        agent = create_agent(model, [], middleware=[middleware])

        async def run() -> Any:
            return await asyncio.gather(*(agent.ainvoke(ask(f"I am user{i}@example.com")) for i in range(20)))

        for i, out in enumerate(asyncio.run(run())):
            self.assertEqual(out["messages"][-1].content, f"you are user{i}@example.com")


class Contact(BaseModel):
    name: str
    email: str
    tags: List[str] = []


@dataclasses.dataclass
class Card:
    email: str


class StructuredOutputTest(unittest.TestCase):
    def test_fields_that_were_not_set_stay_unset(self) -> None:
        class Patch(BaseModel):
            email: str = ""
            phone: str = ""

        def answer(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[{"name": "Patch", "args": {"email": token(messages)}, "id": "c1"}])

        out = agent_for(ScriptedModel(script=[answer]), response_format=ToolStrategy(Patch)).invoke(ask(f"I am {EMAIL}"))
        self.assertEqual(out["structured_response"].model_dump(exclude_unset=True), {"email": EMAIL})

    def test_a_key_in_context_is_redacted_once(self) -> None:
        class Key(BaseModel):
            key: str = Field(pattern=r"^AKIA[A-Z0-9]{16}\.?$")

        def answer(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[{"name": "Key", "args": {"key": PH.findall(messages[0].content)[0]}, "id": "c1"}])

        model = ScriptedModel(script=[answer])
        out = agent_for(model, response_format=ToolStrategy(Key), options={}).invoke(ask("Rotate it. api_key: AKIAIOSFODNN7EXAMPLE. Thanks"))
        self.assertTrue(out["structured_response"].key.startswith("AKIAIOSFODNN7EXAMPLE"))
        self.assertEqual(len(PH.findall(model.seen[0][0].content)), 1)

    def test_tool_strategy(self) -> None:
        def answer(messages: Any) -> AIMessage:
            return AIMessage("", tool_calls=[
                {"name": "Contact", "args": {"name": "Ada", "email": token(messages), "tags": [token(messages)]}, "id": "s1"},
            ])

        out = agent_for(ScriptedModel(script=[answer]), response_format=ToolStrategy(Contact)).invoke(ask(f"Ada, {EMAIL}"))
        self.assertEqual(out["structured_response"], Contact(name="Ada", email=EMAIL, tags=[EMAIL]))
        self.assertIsNone(PH.search(sent(out["messages"])))

    def test_provider_strategy(self) -> None:
        # The value has a quote in it: the JSON answer has to stay valid.
        secret = 'pa"ss word1'
        for schema in (Contact, Card):
            def answer(messages: Any) -> AIMessage:
                fields = {"email": token(messages, "CUSTOM")}
                return AIMessage(json.dumps({**fields, "name": "Ada"} if schema is Contact else fields))

            agent = agent_for(ScriptedModel(script=[answer]), options={"terms": [secret]}, response_format=ProviderStrategy(schema))
            out = agent.invoke(ask(f"Ada, {secret}"))
            self.assertIsInstance(out["structured_response"], schema)
            self.assertEqual(out["structured_response"].email, secret)
            self.assertEqual(json.loads(out["messages"][-1].content)["email"], secret)


def split(text: str, size: int) -> List[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


class StreamTest(unittest.TestCase):
    def collect(self, agent: Any, inputs: Any) -> List[Any]:
        """The same run, streamed from the sync and from the async agent."""
        async def run() -> Any:
            return [part async for part in agent.astream(inputs, stream_mode="messages")]

        return [list(agent.stream(inputs, stream_mode="messages")), asyncio.run(run())]

    def test_text_is_restored_across_chunks(self) -> None:
        for size in (1, 3, 7, 1000):
            for ending in (".", " [", " [FR_EMAIL_"):
                def answer(messages: Any) -> Any:
                    return [AIMessageChunk(piece) for piece in split(f"Hi {token(messages)}, bye{ending}", size)]

                agent = agent_for(StreamingModel(script=[answer, answer]))
                for is_async, parts in enumerate(self.collect(agent, ask(f"I am {EMAIL}"))):
                    chunks = [message for message, _ in parts]
                    self.assertEqual("".join(message.content for message in chunks), f"Hi {EMAIL}, bye{ending}")
                    self.assertEqual(len({message.id for message in chunks}), 1)
                    # LangGraph does not stream from async nodes before Python 3.11.
                    if size < 7 and (not is_async or sys.version_info >= (3, 11)):
                        self.assertGreater(len(chunks), 5)

    def test_streaming_does_not_change_the_final_message(self) -> None:
        def answer(messages: Any) -> Any:
            return [AIMessageChunk(piece) for piece in split(f"Hi {token(messages)} [", 5)]

        agent = agent_for(StreamingModel(script=[answer]))
        parts = list(agent.stream(ask(f"I am {EMAIL}"), stream_mode=["messages", "values"]))
        final = [data for mode, data in parts if mode == "values"][-1]
        self.assertEqual(final["messages"][-1].content, f"Hi {EMAIL} [")

    def test_tool_calls_and_blocks(self) -> None:
        secret = 'pa"ss word1'

        def answer(messages: Any) -> Any:
            ph = token(messages, "CUSTOM")
            args = json.dumps({"to": ph})
            return [
                AIMessageChunk([{"type": "thinking", "thinking": f"it is {ph}", "index": 0}]),
                *(AIMessageChunk([{"type": "text", "text": piece, "index": 1}]) for piece in split(f"To {ph}", 9)),
                AIMessageChunk("", tool_call_chunks=[{"name": "send", "args": "", "id": "c1", "index": 2}]),
                *(AIMessageChunk("", tool_call_chunks=[{"name": None, "args": piece, "id": None, "index": 2}]) for piece in split(args, 6)),
            ]

        got = []

        def send(to: str) -> str:
            """Send."""
            got.append(to)
            return "ok"

        agent = agent_for(StreamingModel(script=[answer, AIMessage("done")]), [send], options={"terms": [secret]})
        parts = list(agent.stream(ask(f"It is {secret}"), stream_mode="messages"))
        self.assertEqual(got, [secret])
        chunks = [message for message, meta in parts if isinstance(message, AIMessageChunk) and meta["langgraph_step"] == 1]
        whole = chunks[0]
        for chunk in chunks[1:]:
            whole += chunk
        self.assertEqual([call["args"] for call in whole.tool_calls], [{"to": secret}])
        blocks = [block for block in whole.content if isinstance(block, dict)]
        self.assertRegex(blocks[0]["thinking"], PH)
        self.assertEqual("".join(block.get("text", "") for block in blocks), f"To {secret}")

    def test_a_model_that_does_not_stream(self) -> None:
        def answer(messages: Any) -> Any:
            return AIMessage(f"Hi {token(messages)}")

        agent = agent_for(ScriptedModel(script=[answer, answer]))
        for parts in self.collect(agent, ask(f"I am {EMAIL}")):
            self.assertEqual([message.content for message, _ in parts], [f"Hi {EMAIL}"])

    def test_without_the_known_handler_the_reply_arrives_whole(self) -> None:
        import flare_redact.langchain as module

        def answer(messages: Any) -> Any:
            return [AIMessageChunk(piece) for piece in split(f"Hi {token(messages)}", 4)]

        known, module._MessageStream = module._MessageStream, None
        try:
            parts = list(agent_for(StreamingModel(script=[answer])).stream(ask(f"I am {EMAIL}"), stream_mode="messages"))
        finally:
            module._MessageStream = known
        self.assertEqual([message.content for message, _ in parts], [f"Hi {EMAIL}"])

    def test_content_block_events(self) -> None:
        def answer(messages: Any) -> Any:
            return [AIMessageChunk(piece) for piece in split(f"Hi {token(messages)} [", 4)]

        agent = agent_for(StreamingModel(script=[answer]))
        if not hasattr(agent, "stream_events"):
            self.skipTest("this LangGraph has no content block events")
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                events = [e for e in agent.stream_events(ask(f"I am {EMAIL}"), version="v3") if e.get("method") == "messages"]
            except (TypeError, ValueError, NotImplementedError):
                self.skipTest("this LangGraph has no content block events")
        payloads = [event["params"]["data"][0] for event in events]
        text = "".join(p["delta"]["text"] for p in payloads if isinstance(p, dict) and p.get("event") == "content-block-delta")
        self.assertEqual(text, f"Hi {EMAIL} [")
        done = [p for p in payloads if isinstance(p, dict) and p.get("event") == "content-block-finish"]
        self.assertEqual(done[0]["content"]["text"], f"Hi {EMAIL} [")


if __name__ == "__main__":
    unittest.main()
