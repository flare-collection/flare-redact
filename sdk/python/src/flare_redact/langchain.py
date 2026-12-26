"""Middleware for LangChain agents: the model sees placeholders, your app the values.

    from langchain.agents import create_agent
    from flare_redact.langchain import FlareRedactMiddleware

    agent = create_agent(
        "openai:gpt-5",
        tools=[send_email],
        middleware=[FlareRedactMiddleware(enable=["pii"])],
    )

Before every model call, secrets and personal data in the system prompt, the
messages, earlier tool calls and tool results are replaced with placeholders.
The reply is restored before LangChain reads it, so tools run with the real
arguments, and the agent state, structured output and message stream hold the
real values. The state itself is never redacted: it is your data, in your
process and in your checkpointer.

List this middleware first: the ones after it then work with placeholders too,
and what they add to the prompt is redacted at the model. Only middleware that
swaps the model, such as ``ModelFallbackMiddleware``, goes before it: text added
after such a swap is not redacted. Middleware that calls a model of its own
outside the agent's model call is not covered: ``SummarizationMiddleware`` sends
it the real conversation, ``AutoModeMiddleware`` and ``LLMToolEmulator`` the
real tool arguments.

Needs ``langchain`` 1.0 or later: ``pip install "flare-redact[langchain]"``.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import re
import threading
from collections import OrderedDict
from contextlib import contextmanager
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Iterator, List, Mapping, Optional, Tuple, Union

try:
    from langchain.agents.middleware import AgentMiddleware
    from langchain_core.callbacks import CallbackManager
    from langchain_core.messages import AIMessage, AIMessageChunk, BaseMessage, convert_to_messages
    from langchain_core.runnables import Runnable, RunnableSequence
    from langchain_core.runnables.config import ensure_config, patch_config, var_child_runnable_config
except ImportError as exc:  # pragma: no cover - depends on the environment
    raise ImportError(
        'flare_redact.langchain needs LangChain 1.0 or later: pip install "flare-redact[langchain]"'
    ) from exc

try:
    from langgraph.pregel._messages import StreamMessagesHandler as _MessageStream
except ImportError:  # pragma: no cover - a LangGraph that moved it
    _MessageStream = None

from .engine import Detector, Hit, Options, map_graph
from .integrations import _per_call_overrides
from .vault import StreamRestorer, Vault, build_json_aware_restore

__all__ = ["FlareRedactMiddleware"]

_NOSTREAM = "nostream"

#: Settings of a request that name the end user, often with an email address.
_USER_SETTINGS = ("user", "safety_identifier")

#: Keys that route a part or point at a file. Never rewritten.
_STRUCTURAL = frozenset({
    "type", "role", "tool_call_id", "tool_use_id", "call_id", "item_id", "container_id", "file_id", "file_uri",
    "image_url", "b64_json", "mime_type", "media_type", "source_type", "cache_control",
})

#: Keys that identify or sign what a model wrote. In a tool result or a user's message they are data.
_FROM_MODEL = frozenset({
    "id", "index", "status", "format", "signature", "signatures", "thought_signature", "encrypted_content",
    "encrypted_index", "encrypted_stdout",
})

#: Content block types whose fields are known. Anything else, such as a dict a
#: tool returned with a ``type`` of its own, is redacted whole, names and ids included.
_KNOWN_BLOCK = re.compile(
    r"^(?:text|text-plain|text_delta|(?:input|output|summary|reasoning)_text|refusal|reasoning|reasoning_content"
    r"|thinking|redacted_thinking|compaction|(?:input_)?(?:image|audio|file)|image_url|video|document|media"
    r"|computer_screenshot|input_json_delta|non_standard|container_upload|function_response|executable_code"
    r"|code_execution_result)$"
    r"|(?:tool_use|tool_result|(?:tool|function|mcp|computer|shell|interpreter|search|generation|patch)_call"
    r"(?:_chunk|_output|_result)?|search_result|execution_result|execution_output|fetch_result)$"
)
_MEDIA_BLOCK = re.compile(r"image|audio|video|file|document|media|^url$")
_ENCODED_BLOCK = re.compile(r"image|audio|video|file|document|media|base64|redacted|encrypted")
_TOOL_BLOCK = re.compile(r"tool|call|function")

#: Fields holding objects of a fixed shape, whether or not they carry a ``type``.
_FIXED_SHAPE = frozenset({
    "source", "function", "file", "input_audio", "citations", "annotations", "tool_calls", "function_call", "audio",
    "reasoning", "reasoning_details", "extras",
})
#: Fields holding content blocks again.
_NESTED_BLOCKS = frozenset({"content", "summary", "output", "value", "tool_outputs"})

#: What a model thought before it answered, or its own summary of the conversation.
_REASONING_BLOCK = re.compile(r"^(?:thinking|redacted_thinking|compaction|reasoning(?:_content|\.\w+)?)$")
#: The same outside the content blocks, where a provider package keeps it beside the answer.
_REASONING_FIELDS = frozenset({"reasoning", "reasoning_content", "reasoning_details"})

_BASE64_URI = re.compile(r"^data:[A-Za-z0-9_.+/;=-]{0,200};base64,", re.I)
_NOT_BASE64 = re.compile(r"[^A-Za-z0-9+/=_\r\n-]")

#: Text fields a model streams piece by piece, and whether the text is JSON.
_DELTAS = {"text": False, "refusal": False, "partial_json": True, "args": True, "arguments": True, "input": True}

Change = Callable[[Any], Any]


def _kind(block: Mapping[Any, Any]) -> str:
    kind = block.get("type")
    return kind if isinstance(kind, str) else ""


def _is_encoded(value: Any) -> bool:
    """Bytes, or text that is base64 from start to end. Prose has spaces, so it is not."""
    if isinstance(value, str):
        return _NOT_BASE64.search(_BASE64_URI.sub("", value)) is None
    return not isinstance(value, (dict, list))


def _is_structural(key: Any, value: Any, kind: str, from_model: bool) -> bool:
    if key in _STRUCTURAL or (from_model and key in _FROM_MODEL):
        return True
    if key == "name":  # the tool a model calls; in what a tool returned, a name is data
        return from_model and (not kind or _TOOL_BLOCK.search(kind) is not None)
    if key == "data":
        return (not kind or _ENCODED_BLOCK.search(kind) is not None) and _is_encoded(value)
    if key == "file_data":
        return _is_encoded(value)
    if key in ("url", "detail"):
        return _MEDIA_BLOCK.search(kind) is not None
    if key == "result":
        return kind == "image_generation_call"
    # LangChain's own maps of ids and signatures, such as __openai_function_call_ids__.
    return from_model and isinstance(key, str) and key.startswith("__")


def _is_signed(part: Any) -> bool:
    """Whether a provider signed or encrypted a part."""
    return isinstance(part, dict) and (
        part.get("type") == "redacted_thinking"
        or any(part.get(key) for key in ("signature", "thought_signature", "encrypted_content"))
        or _is_signed(part.get("extras"))
    )


class _Mapper:
    """Applies one change to every text of a message that a model reads or wrote.

    Reasoning is never restored, so the state keeps the placeholders the model
    wrote. A provider rejects signed reasoning that comes back changed; other
    reasoning is redacted like any text when it is sent again.
    """

    def __init__(self, change: Change, restoring: bool) -> None:
        self.change = change
        self.restoring = restoring

    def _keeps(self, reasoning: Any) -> bool:
        return self.restoring or _is_signed(reasoning)

    def data(self, value: Any, field: str) -> Any:
        """Plain data, with the name of its field, so one called ``password`` is still recognised."""
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, str) and _BASE64_URI.match(value) and _is_encoded(value):
            return value
        return self._names(self.change({field: value})[field])

    def _names(self, value: Any) -> Any:
        """The member names in it too: a provider gets them as text, and a model fills them in."""
        if isinstance(value, dict):
            return {self.change(name) if isinstance(name, str) else name: self._names(item) for name, item in value.items()}
        return [self._names(item) for item in value] if isinstance(value, list) else value

    def part(self, value: Any, field: str, from_model: bool, fixed_shape: bool = False) -> Any:
        if isinstance(value, list):
            return [self.part(item, field, from_model, fixed_shape) for item in value]
        if isinstance(value, dict) and (fixed_shape or _KNOWN_BLOCK.search(_kind(value))):
            return self._fields(value, from_model)
        return self.data(value, field)

    def _fields(self, block: Dict[Any, Any], from_model: bool) -> Dict[Any, Any]:
        kind = _kind(block)
        if from_model and _REASONING_BLOCK.match(kind) and self._keeps(block):
            return block
        out: Dict[Any, Any] = {}
        for key, value in block.items():
            if _is_structural(key, value, kind, from_model) or (
                from_model and key in _REASONING_FIELDS and self._keeps(value)
            ):
                out[key] = value
            elif key in _FIXED_SHAPE or key in _NESTED_BLOCKS:
                out[key] = self.part(value, key, from_model, key in _FIXED_SHAPE)
            else:
                out[key] = self.data(value, key)
        return out

    def message(self, message: BaseMessage) -> Any:
        role = getattr(message, "role", None)
        # Only a model signs its reasoning; the same fields in a tool result are just data.
        from_model = isinstance(message, AIMessage) or role == "assistant"
        update: Dict[str, Any] = {"content": self.part(message.content, "content", from_model)}
        for field in ("tool_calls", "invalid_tool_calls", "tool_call_chunks"):
            if getattr(message, field, None):
                update[field] = self.part(getattr(message, field), field, from_model, True)
        if message.additional_kwargs:
            update["additional_kwargs"] = self._fields(message.additional_kwargs, from_model)
        # Who wrote it, often an email. The name of a tool or an agent is not data.
        if (message.type == "human" or role == "user") and message.name:
            update["name"] = self.change(message.name)
        return message.model_copy(update=update)

    def text(self, text: Union[str, BaseMessage]) -> Any:
        return self.message(text) if isinstance(text, BaseMessage) else self.change(text)


def _frozen(value: Any) -> Any:
    """A copy of the lists and dicts in a value, to see later whether one was edited in place."""
    if isinstance(value, dict):
        return tuple((key, _frozen(item)) for key, item in value.items())
    return tuple(map(_frozen, value)) if isinstance(value, (list, tuple)) else value


def _contents(message: BaseMessage) -> Any:
    fields = ("content", "additional_kwargs", "tool_calls", "invalid_tool_calls", "name")
    return tuple(_frozen(getattr(message, field, None)) for field in fields)


class _Call:
    """One model call: its vault, and the messages it has redacted so far."""

    def __init__(self, vault: Vault) -> None:
        self.vault = vault
        # By id: the message, which keeps the id taken, and what it held.
        self._done: Dict[int, Tuple[BaseMessage, Any]] = {}
        self._prompt: Any = None

    def _is_done(self, text: Union[str, BaseMessage]) -> bool:
        if isinstance(text, str):
            return False
        done = self._done.get(id(text))
        if done is not None:  # a later middleware may have edited it in place
            return done[1] == _contents(text)
        # LangChain makes a new system message out of the redacted prompt.
        return text.type == "system" and self._prompt is not None and _frozen(text.content) == self._prompt

    def _redact(self, texts: List[Any]) -> List[Any]:
        """Messages and plain strings, each redacted once."""
        size = len(self.vault)
        redact = _Mapper(self.vault.redact, restoring=False)
        texts = [text if self._is_done(text) else redact.text(self._real(text)) for text in texts]
        if len(self.vault) > size:
            # A value found in one is hidden in the ones before it too.
            hide = _Mapper(self.vault._hide_known, restoring=False)
            texts = [hide.text(text) for text in texts]
        self._done.update((id(text), (text, _contents(text))) for text in texts if isinstance(text, BaseMessage))
        return texts

    def _real(self, text: Union[str, BaseMessage]) -> Any:
        # Something built on redacted text goes back to the real values first,
        # so no placeholder ends up inside the value of another one.
        return _Mapper(self.vault.restore, restoring=True).text(text) if len(self.vault) else text

    def request(self, request: Any) -> Any:
        # LangChain 1.0 has the system prompt as text only, later versions as a message.
        prompt = next((n for n in ("system_message", "system_prompt") if getattr(request, n, None) is not None), None)
        first = [getattr(request, prompt)] if prompt else []
        settings = dict(getattr(request, "model_settings", None) or {})
        change = _Mapper(self.vault.redact, restoring=False)
        for name in _USER_SETTINGS:
            if settings.get(name) is not None:
                settings[name] = change.data(settings[name], name)
        redacted = self._redact([*first, *request.messages])
        fields: Dict[str, Any] = {"model": _Model(request.model, self)}
        if any(settings.get(name) is not None for name in _USER_SETTINGS):
            fields["model_settings"] = self.vault._hide_known(settings)
        if prompt:
            fields[prompt] = redacted.pop(0)
            self._prompt = _frozen(getattr(fields[prompt], "content", fields[prompt]))
        fields["messages"] = redacted
        return request.override(**fields)

    def input(self, value: Any) -> Any:
        """What reaches the model, with anything a later middleware added."""
        if isinstance(value, str):
            return self._redact([value])[0]
        return self._redact(value.to_messages() if hasattr(value, "to_messages") else convert_to_messages(value))


#: What a model is asked for to get another one like it.
_MAKES_MODEL = frozenset({
    "bind_tools", "with_structured_output", "configurable_fields", "configurable_alternatives", "model_copy", "copy",
})


class _Model(Runnable):
    """The agent's model with one call around it: redacts what reaches it, restores what it says.

    LangChain checks structured output before a middleware sees the reply, so
    the reply is restored here: a field that must be an email address gets one.
    The rest of the ``Runnable`` interface (``batch``, ``transform``, ``|`` and
    so on) is built on the methods below.
    """

    def __init__(self, model: Any, call: _Call) -> None:
        self._model = model
        self._call = call

    @property  # type: ignore[misc]
    def __class__(self) -> Any:  # LangChain asks which provider's model it is
        # A chain takes a sequence apart and would run its steps without this call.
        return _Model if isinstance(self._model, RunnableSequence) else type(self._model)

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._model, name)
        if name == "bound":
            return _Model(value, self._call)
        return self._wrapped(value) if name in _MAKES_MODEL else value

    def _wrapped(self, method: Callable[..., Any]) -> Callable[..., Any]:
        return lambda *args, **kwargs: _Model(method(*args, **kwargs), self._call)

    def _restored(self, value: Any) -> Any:
        return _restore_value(value, self._call.vault)

    @property
    def InputType(self) -> Any:  # noqa: N802 - the name in Runnable
        return self._model.InputType

    @property
    def OutputType(self) -> Any:  # noqa: N802
        return self._model.OutputType

    def get_name(self, *args: Any, **kwargs: Any) -> str:
        return str(self._model.get_name(*args, **kwargs))

    # These set the model up and leave the call to it.

    def bind(self, **kwargs: Any) -> Any:
        return self._wrapped(self._model.bind)(**kwargs)

    def with_config(self, *args: Any, **kwargs: Any) -> Any:
        return self._wrapped(self._model.with_config)(*args, **kwargs)

    def with_retry(self, **kwargs: Any) -> Any:
        return self._wrapped(self._model.with_retry)(**kwargs)

    def with_fallbacks(self, *args: Any, **kwargs: Any) -> Any:
        return self._wrapped(self._model.with_fallbacks)(*args, **kwargs)

    # These send something to it.

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        return self._restored(self._model.invoke(self._call.input(input), config, **kwargs))

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        return self._restored(await self._model.ainvoke(self._call.input(input), config, **kwargs))

    def stream(self, input: Any, config: Any = None, **kwargs: Any) -> Iterator[Any]:
        redacted = self._call.input(input)
        reply = _StreamedReply(self._call.vault, json_answer=False)
        for chunk in self._model.stream(redacted, config, **kwargs):
            yield reply.chunk(chunk) if isinstance(chunk, AIMessageChunk) else self._restored(chunk)
        rest = reply.rest()
        if rest is not None:
            yield rest

    async def astream(self, input: Any, config: Any = None, **kwargs: Any) -> AsyncIterator[Any]:
        redacted = self._call.input(input)
        reply = _StreamedReply(self._call.vault, json_answer=False)
        async for chunk in self._model.astream(redacted, config, **kwargs):
            yield reply.chunk(chunk) if isinstance(chunk, AIMessageChunk) else self._restored(chunk)
        rest = reply.rest()
        if rest is not None:
            yield rest

    def generate(self, messages: List[Any], *args: Any, **kwargs: Any) -> Any:
        return self._restored(self._model.generate([self._call.input(each) for each in messages], *args, **kwargs))

    async def agenerate(self, messages: List[Any], *args: Any, **kwargs: Any) -> Any:
        return self._restored(await self._model.agenerate([self._call.input(each) for each in messages], *args, **kwargs))

    def generate_prompt(self, prompts: List[Any], *args: Any, **kwargs: Any) -> Any:
        return self.generate(prompts, *args, **kwargs)

    async def agenerate_prompt(self, prompts: List[Any], *args: Any, **kwargs: Any) -> Any:
        return await self.agenerate(prompts, *args, **kwargs)

    def get_num_tokens_from_messages(self, messages: Any, *args: Any, **kwargs: Any) -> int:
        # Some providers count on their side.
        return int(self._model.get_num_tokens_from_messages(self._call.input(messages), *args, **kwargs))


def _restore_value(value: Any, vault: Vault) -> Any:
    """Restore a message or structured output: plain data, a pydantic model or a dataclass.

    A value with nothing to restore comes back as it is, so a pydantic model
    still knows which of its fields were set.
    """
    if isinstance(value, str):
        restored = vault.restore(value)
        return value if restored == value else restored
    if isinstance(value, BaseMessage):
        return _restore_message(value, vault)
    if isinstance(value, dict):
        pairs = [(_restore_value(key, vault), _restore_value(item, vault)) for key, item in value.items()]
        same = all(new is old for pair, item in zip(pairs, value.items()) for new, old in zip(pair, item))
        return value if same else dict(pairs)
    if isinstance(value, (list, set, frozenset)) or type(value) is tuple:
        items = [_restore_value(item, vault) for item in value]
        return value if all(new is old for new, old in zip(items, value)) else type(value)(items)
    if isinstance(value, type):
        return value
    fields = getattr(type(value), "model_fields", None)
    is_model = isinstance(fields, Mapping) and hasattr(value, "model_copy")
    if is_model:
        names = [*fields, *(getattr(value, "model_extra", None) or {})]  # type: ignore[misc]
    elif dataclasses.is_dataclass(value):
        names = [field.name for field in dataclasses.fields(value) if hasattr(value, field.name)]
    else:
        return value
    changed = {name: new for name in names for old in (getattr(value, name),) for new in (_restore_value(old, vault),) if new is not old}
    if not changed:
        return value
    if is_model:
        return value.model_copy(update=changed)
    clone = copy.copy(value)
    for name, new in changed.items():
        object.__setattr__(clone, name, new)
    return clone


def _restore_message(message: Any, vault: Vault) -> Any:
    return _Mapper(vault.restore, restoring=True).message(message)


def _restore_response(response: Any, vault: Vault) -> Any:
    if isinstance(response, BaseMessage):
        return _restore_message(response, vault)
    if hasattr(response, "model_response"):  # carries state updates of another middleware along
        return dataclasses.replace(response, model_response=_restore_response(response.model_response, vault))
    return dataclasses.replace(
        response,
        result=[_restore_message(message, vault) for message in response.result],
        structured_response=_restore_value(response.structured_response, vault),
    )


class _StreamedReply:
    """Restores one streamed reply, chunk by chunk, on copies.

    Every text the model streams has its own restorer, so a placeholder split
    over several chunks is held back until it is whole. Reasoning keeps its
    placeholders, as in the finished message.
    """

    def __init__(self, vault: Vault, json_answer: bool) -> None:
        self._vault = vault
        self._json_answer = json_answer
        self._mapper = _Mapper(vault.restore, restoring=True)
        self._restorers: Dict[Tuple[Any, ...], StreamRestorer] = {}
        self._last: Any = None

    def _push(self, key: Tuple[Any, ...], text: str, json: bool) -> str:
        restorer = self._restorers.get(key)
        if restorer is None:
            # Structured output arrives as JSON in the answer text.
            json = json or (self._json_answer and text.lstrip()[:1] in ("", "{", "["))
            restorer = self._restorers[key] = self._vault.stream(json=json)
        return restorer.push(text)

    def _tail(self, key: Tuple[Any, ...]) -> str:
        restorer = self._restorers.get(key)
        return restorer.flush() if restorer is not None else ""

    def _tails(self) -> List[Tuple[Tuple[Any, ...], str]]:
        return [(key, tail) for key in list(self._restorers) for tail in (self._tail(key),) if tail]

    # -- message chunks ------------------------------------------------------ #

    def _block(self, block: Any, position: int) -> Any:
        if not isinstance(block, dict):
            return self._push(("content",), block, False) if isinstance(block, str) else block
        if _REASONING_BLOCK.match(_kind(block)):
            return block
        index = block.get("index", position)
        pieces = {
            key: self._push(("block", block.get("type"), index, key), value, _DELTAS[key])
            for key, value in block.items()
            if key in _DELTAS and isinstance(value, str)
        }
        return {**self._mapper.part({k: v for k, v in block.items() if k not in pieces}, "content", True), **pieces}

    def chunk(self, message: AIMessageChunk) -> AIMessageChunk:
        self._last = message
        content = message.content
        if isinstance(content, str):
            content = self._push(("content",), content, False) if content else content
        else:
            content = [self._block(block, position) for position, block in enumerate(content)]
        calls = [
            {**call, "args": self._push(("call", call.get("index", at)), call["args"], True)} if call.get("args") else call
            for at, call in enumerate(message.tool_call_chunks)
        ]
        kwargs = dict(message.additional_kwargs)
        if isinstance(kwargs.get("refusal"), str):
            kwargs["refusal"] = self._push(("refusal",), kwargs["refusal"], False)
        if isinstance(kwargs.get("tool_calls"), list):
            kwargs["tool_calls"] = [self._provider_call(call, at) for at, call in enumerate(kwargs["tool_calls"])]
        if getattr(message, "chunk_position", None) == "last":
            for key, tail in self._tails():
                content, calls, kwargs = _append(content, calls, kwargs, key, tail)
        return self._rebuilt(message, content, calls, kwargs)

    def _provider_call(self, call: Any, position: int) -> Any:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, dict) or not isinstance(function.get("arguments"), str):
            return call
        text = self._push(("provider call", call.get("index", position)), function["arguments"], True)
        return {**call, "function": {**function, "arguments": text}}

    def _rebuilt(self, message: AIMessageChunk, content: Any, calls: List[Any], kwargs: Dict[str, Any]) -> AIMessageChunk:
        # Through the constructor: it works out `tool_calls` from the chunks again.
        fields = {name: value for name, value in message.__dict__.items() if name not in ("tool_calls", "invalid_tool_calls")}
        fields.update(message.model_extra or {})
        fields.update(content=content, tool_call_chunks=calls, additional_kwargs=kwargs)
        if not calls:
            fields["tool_calls"] = self._mapper.part(message.tool_calls, "tool_calls", True, True)
            fields["invalid_tool_calls"] = self._mapper.part(message.invalid_tool_calls, "invalid_tool_calls", True, True)
        return AIMessageChunk(**fields)

    def rest(self) -> Optional[AIMessageChunk]:
        """Text still held back when the reply ended without a last chunk."""
        tails = self._tails()
        if not tails or self._last is None:
            return None
        content: Any = "" if isinstance(self._last.content, str) else []
        calls: List[Any] = []
        kwargs: Dict[str, Any] = {}
        for key, tail in tails:
            content, calls, kwargs = _append(content, calls, kwargs, key, tail)
        return AIMessageChunk(content=content, tool_call_chunks=calls, additional_kwargs=kwargs, id=self._last.id)

    # -- content block events ------------------------------------------------ #

    def event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """One event of the content block protocol, as the events to pass on."""
        kind, index = event.get("event"), event.get("index")
        if kind == "content-block-delta" and isinstance(event.get("delta"), dict):
            delta = event["delta"]
            if delta.get("type") == "reasoning-delta":
                return [event]
            if delta.get("type") == "block-delta":
                # Fields replace the block's; the arguments so far come again each time.
                fields = delta.get("fields")
                if not isinstance(fields, dict) or _REASONING_BLOCK.match(_kind(fields)):
                    return [event]
                whole = dict(fields)
                for name, value in fields.items():
                    if name in _DELTAS and isinstance(value, str):
                        whole[name] = self._vault.stream(json=_DELTAS[name]).push(value)
                return [{**event, "delta": {**delta, "fields": whole}}]
            changed = {
                name: self._push(("event", index, name), value, _DELTAS[name])
                for name, value in delta.items()
                if name in _DELTAS and isinstance(value, str)
            }
            return [{**event, "delta": {**delta, **changed}}]
        if kind in ("content-block-start", "content-block-finish") and isinstance(event.get("content"), dict):
            out = [] if kind.endswith("start") else [
                {"event": "content-block-delta", "index": index, "delta": {"type": _EVENT_DELTAS[name], name: tail}}
                for name in _EVENT_DELTAS
                for tail in (self._tail(("event", index, name)),)
                if tail
            ]
            return [*out, {**event, "content": self._mapper.part(event["content"], "content", True)}]
        return [event]


_EVENT_DELTAS = {"text": "text-delta", "args": "tool-call-delta"}


def _append(content: Any, calls: List[Any], kwargs: Dict[str, Any], key: Tuple[Any, ...], tail: str) -> Tuple[Any, List[Any], Dict[str, Any]]:
    """Add a held-back tail to the field it was streamed in."""
    if key[0] == "call":
        return content, [*calls, {"name": None, "args": tail, "id": None, "index": key[1], "type": "tool_call_chunk"}], kwargs
    if key[0] == "provider call":
        call = {"index": key[1], "function": {"arguments": tail}}
        return content, calls, {**kwargs, "tool_calls": [*kwargs.get("tool_calls", ()), call]}
    if key[0] == "refusal":
        return content, calls, {**kwargs, "refusal": kwargs.get("refusal", "") + tail}
    if key[0] == "block":
        _, kind, index, field = key
        blocks = content if isinstance(content, list) else [content] if content else []
        return [*blocks, {"type": kind, "index": index, field: tail}], calls, kwargs
    return content + tail if isinstance(content, str) else [*content, tail], calls, kwargs


@contextmanager
def _restored_stream(vault: Vault, json_answer: bool) -> Iterator[None]:
    """Make ``stream_mode="messages"`` show the reply with its real values.

    LangGraph listens to the model through a callback handler. For this call it
    is replaced by a copy that restores what it passes on; the chunks the model
    itself adds up are not touched. If the handler is not one we know, the reply
    is not streamed and arrives as one restored message.
    """
    config = ensure_config()
    replies: Dict[int, Tuple[Any, _StreamedReply, Callable[[Any], None], Tuple[Any, ...]]] = {}
    copies: Dict[int, Any] = {}

    def restoring(handler: Any) -> Any:
        if id(handler) in copies:
            return copies[id(handler)]
        send = handler.stream

        def stream(part: Any) -> None:
            namespace, mode, (payload, metadata) = part
            whole = isinstance(payload, BaseMessage) and not isinstance(payload, AIMessageChunk)
            if whole:
                send((namespace, mode, (_restore_message(payload, vault), metadata)))
                return
            # One dict of metadata per model run; a retry is a run of its own.
            if id(metadata) not in replies:
                replies[id(metadata)] = (metadata, _StreamedReply(vault, json_answer), send, (namespace, mode))
            reply = replies[id(metadata)][1]
            if isinstance(payload, AIMessageChunk):
                send((namespace, mode, (reply.chunk(payload), metadata)))
            elif isinstance(payload, dict):
                for event in reply.event(payload):
                    send((namespace, mode, (event, metadata)))
            else:
                send(part)

        clone = copies[id(handler)] = copy.copy(handler)
        clone.stream = stream
        return clone

    known = _MessageStream is not None
    manager = CallbackManager.configure(
        config.get("callbacks"), inheritable_tags=None if known else [_NOSTREAM]
    )
    if known:
        for name in ("handlers", "inheritable_handlers"):
            handlers = getattr(manager, name)
            setattr(manager, name, [restoring(h) if isinstance(h, _MessageStream) else h for h in handlers])
    token = var_child_runnable_config.set(patch_config(config, callbacks=manager))
    try:
        yield
        for metadata, reply, send, (namespace, mode) in list(replies.values()):
            rest = reply.rest()
            if rest is not None:
                send((namespace, mode, (rest, metadata)))
    finally:
        var_child_runnable_config.reset(token)


class _ScanCache:
    """Where the findings of recent texts are, so a long history is scanned once.

    An agent sends its whole history on every model call. Kept per text: a digest
    of it, and the detector and position of each finding. No text, no values.
    """

    def __init__(self, size: int = 4096) -> None:
        self._size = size
        self._lock = threading.Lock()
        self._spans: "OrderedDict[bytes, Tuple[Tuple[Detector, int, int, float], ...]]" = OrderedDict()

    def scan(self, text: str, scan: Callable[[str], List[Hit]]) -> List[Hit]:
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
        with self._lock:
            spans = self._spans.get(key)
            if spans is not None:
                self._spans.move_to_end(key)
        if spans is None:
            hits = scan(text)
            with self._lock:
                self._spans[key] = tuple((hit.detector, hit.start, hit.end, hit.confidence) for hit in hits)
                if len(self._spans) > self._size:
                    self._spans.popitem(last=False)
            return hits
        return [Hit(detector, start, end, text[start:end], confidence) for detector, start, end, confidence in spans]


class _CallVault(Vault):
    __slots__ = ("cache", "_restorer")
    cache: _ScanCache
    _restorer: Tuple[int, Callable[[str], str]]

    def _scan(self, text: str) -> List[Hit]:
        return self.cache.scan(text, super()._scan)

    def restore(self, value: Any) -> Any:
        # A reply holds many texts. The restorer is built again only when the vault has grown.
        size, restorer = getattr(self, "_restorer", (-1, None))
        if restorer is None or size != len(self):
            entries = self.entries()
            restorer = build_json_aware_restore(entries)
            self._restorer = (len(entries), restorer)
        return map_graph(value, restorer)


class FlareRedactMiddleware(AgentMiddleware):
    """Redact what an agent sends to its model and restore what comes back.

    Takes the options of :class:`flare_redact.Vault`: ``enable=["pii"]``,
    ``disable``, ``terms``, ``keys``, ``allow``, ``placeholder_key`` and so on.

    A value keeps its placeholder on every turn, so the provider's prompt cache
    still works. The key for that is drawn when the middleware is created; pass
    your own ``placeholder_key`` to keep the placeholders after a restart or
    across several processes.
    """

    def __init__(self, options: Union[Options, Mapping[str, Any], None] = None, **overrides: Any) -> None:
        super().__init__()
        self._options = options
        self._overrides = _per_call_overrides(overrides)
        self._cache = _ScanCache()
        self._vault()  # a wrong option fails here, not on the first model call

    def _vault(self) -> Vault:
        # One vault per model call, so parallel runs never see each other's values.
        vault = _CallVault(self._options, **self._overrides)
        vault.cache = self._cache
        return vault

    def wrap_model_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        call = _Call(self._vault())
        redacted = call.request(request)
        with _restored_stream(call.vault, getattr(request, "response_format", None) is not None):
            response = handler(redacted)
        return _restore_response(response, call.vault)

    async def awrap_model_call(self, request: Any, handler: Callable[[Any], Awaitable[Any]]) -> Any:
        call = _Call(self._vault())
        redacted = call.request(request)
        with _restored_stream(call.vault, getattr(request, "response_format", None) is not None):
            response = await handler(redacted)
        return _restore_response(response, call.vault)
