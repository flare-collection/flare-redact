"""Reversible redaction: vaults, sessions and stream restoration.

Masking is one-way, which is the right default for logs and the wrong one for a
model call. A vault swaps each secret for a stable opaque placeholder and
remembers the mapping, so you can send the redacted text to a model and put the
originals back into its answer. The model never sees the data; your user still
gets the right reply.

Placeholders are opaque by default — random, not numbered — so the text that
leaves your process does not also disclose how many distinct people or secrets
the conversation involves.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import itertools
import json as _json
import re
import secrets
import threading
import unicodedata
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Pattern, Sequence, Set, Tuple, Union

from .engine import (
    Hit, Options, SensitiveRule, allow_matcher, key_matcher, map_graph, resolve_detectors, scan_string,
)

__all__ = [
    "Vault", "Session", "StreamRestorer", "build_restore", "build_json_aware_restore",
    "escape_entries_for_json", "is_json_document", "requests_json_output", "restore",
]

PlaceholderFn = Callable[[str, int], str]


def _opaque_placeholder(detector_id: str, _index: int) -> str:
    return f"[FR_{detector_id.upper()}_{secrets.token_hex(12)}]"


def _readable_placeholder(detector_id: str, index: int) -> str:
    return f"[{detector_id.upper()}_{index}]"


def _keyed_token(key: bytes, detector_id: str, value: str) -> str:
    """The same 24 hex digits as a random placeholder, from an HMAC instead (SPEC section 11)."""
    message = f"{detector_id}\u0000{value}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).digest()[:12].hex()


def build_restore(entries: Sequence[Tuple[str, str]]) -> Callable[[str], str]:
    """A single-pass restorer for placeholder → original pairs.

    Longer placeholders are matched first, so a token that is a prefix of another
    cannot clobber its peer and restore the wrong secret.
    """
    if not entries:
        return lambda text: text
    ordered = sorted(entries, key=lambda pair: -len(pair[0]))
    lookup = dict(ordered)
    pattern = re.compile("|".join(re.escape(placeholder) for placeholder, _ in ordered))
    return lambda text: pattern.sub(lambda m: lookup.get(m.group(0), m.group(0)), text)


_JSON_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}
_NEEDS_ESCAPE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')
_JSON_WHITESPACE = " \t\n\r"


def _json_escape(value: str) -> str:
    """``value`` as it must appear inside a JSON string literal (FRS-1 §11)."""
    return _NEEDS_ESCAPE.sub(lambda m: _JSON_ESCAPES.get(m.group(0)) or f"\\u{ord(m.group(0)):04x}", value)


def escape_entries_for_json(entries: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Each original escaped for the inside of a JSON string literal.

    A placeholder can only sit inside a string in valid JSON, so an original
    spliced in this form keeps the JSON valid, and quotes, backslashes or control
    characters in it cannot end the string and add or replace fields.
    """
    return [(placeholder, _json_escape(original)) for placeholder, original in entries]


_SIMPLE_UNESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")


def _hex4(text: str, at: int) -> int:
    digits = text[at : at + 4]
    return int(digits, 16) if _HEX4.fullmatch(digits) else -1


def _decode_json_string_content(text: str) -> Optional[str]:
    """``text`` read as the content of a JSON string literal, or ``None`` when it
    is not valid content: an unescaped quote or control character, an unknown or
    cut-off escape, or a ``\\u`` escape that leaves a lone surrogate (FRS-1 §11)."""
    out: List[str] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == '"' or char < " ":
            return None
        if char != "\\":
            out.append(char)
            i += 1
            continue
        simple = _SIMPLE_UNESCAPES.get(text[i + 1 : i + 2])
        if simple is not None:
            out.append(simple)
            i += 2
            continue
        if text[i + 1 : i + 2] != "u":
            return None
        unit = _hex4(text, i + 2)
        i += 6
        if unit < 0 or 0xDC00 <= unit <= 0xDFFF:
            return None
        if 0xD800 <= unit <= 0xDBFF:
            low = _hex4(text, i + 2) if text[i : i + 2] == "\\u" else -1
            if not 0xDC00 <= low <= 0xDFFF:
                return None
            out.append(chr(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)))
            i += 6
            continue
        out.append(chr(unit))
    return "".join(out)


def _is_word(char: str) -> bool:
    """An ASCII letter, a digit or ``_``.

    Other letters do not count: Chinese, Japanese, Korean and Thai text puts a
    value right next to its own words.
    """
    return char == "_" or (char.isascii() and char.isalnum())


def _is_searchable(original: str) -> bool:
    """Whether a stored original is looked for in other text (FRS-1 §11).

    Short values, and short plain words such as ``secret``, turn up in ordinary
    text; the upper limit bounds the work a hostile value can cause.
    """
    if not 6 <= len(original) <= 8192:
        return False
    return len(original) >= 8 or not all(unicodedata.category(char)[0] in "LM" for char in original)


def _starts_escape(text: str, at: int) -> bool:
    """Whether a backslash at ``at`` starts an escape: an even number of backslashes stand before it."""
    if text[at] != "\\":
        return False
    first = at
    while first > 0 and text[first - 1] == "\\":
        first -= 1
    return (at - first) % 2 == 0


def _after_escape(text: str, at: int) -> bool:
    """Whether the text before ``at`` ends in a JSON escape such as ``\\n`` or ``\\u0020``."""
    if at > 1 and text[at - 1] in "bfnrt" and _starts_escape(text, at - 2):
        return True
    return at > 5 and text[at - 5] == "u" and _hex4(text, at - 4) >= 0 and _starts_escape(text, at - 6)


_HEAD = 6
_QUOTES = re.compile(r'\\.|"', re.S)


def _common_start(a: str, b: str) -> int:
    """How many characters two strings have in common at the start."""
    low, high = 0, min(len(a), len(b))
    while low < high:
        middle = (low + high + 1) // 2
        if a[low:middle] == b[low:middle]:
            low = middle
        else:
            high = middle - 1
    return low


class _Known:
    """A string to look for: a stored original, or a placeholder, which stays as it is."""

    __slots__ = ("text", "size", "placeholder", "word_start", "word_end", "depth", "prefix", "jump", "open", "token")

    def __init__(self, text: str, placeholder: Optional[str], word_start: bool = False, word_end: bool = False) -> None:
        self.text = text
        self.size = len(text)
        self.placeholder = placeholder  # None for a placeholder itself
        self.word_start = word_start
        self.word_end = word_end
        # How many strings lead up to this one through ``prefix``, itself included.
        self.depth = 1
        # The longest other string that this one starts with.
        self.prefix: Optional[_Known] = None
        # A string further up the same line, so a search along it takes logarithmic time.
        self.jump: Optional[_Known] = None
        # The longest one up the line that does not end inside a word of this one.
        self.open: Optional[_Known] = None
        # The longest one up the line that is a placeholder.
        self.token: Optional[_Known] = None

    def link(self, prefix: "Optional[_Known]") -> None:
        """Set what follows from ``prefix``. The links of the prefix itself must be set already."""
        self.prefix = prefix
        if prefix is None:
            self.depth = 1
            self.jump = self.open = self.token = None
            return
        far = prefix.jump
        near = far.depth if far is not None else 0
        beyond = far.jump if far is not None else None
        self.depth = prefix.depth + 1
        self.jump = beyond if prefix.depth - near == near - (beyond.depth if beyond is not None else 0) else prefix
        if prefix.placeholder is None:
            self.open = self.token = prefix
            return
        self.token = prefix.token
        self.open = prefix.open if prefix.word_end and _is_word(self.text[prefix.size]) else prefix


class _KnownValues:
    """Finds stored originals in text and replaces them with their placeholders.

    Placeholders already in the text are stepped over whole, so text inside one
    is never rewritten. With ``in_json``, for text that is a JSON document,
    originals are looked for as they are written there.

    Strings with the same first characters are kept in one sorted list. At a
    position, every string that matches there is the last one that does not sort
    after the rest of the text, or up its line of prefixes, so the cost hardly
    grows with the number of stored values, whatever they look like. A new value
    is added without a rebuild.
    """

    __slots__ = (
        "_in_json", "_groups", "_known", "_longest", "_first", "_starts", "_short", "_size", "_originals",
        "_run_start", "_run_end", "_quotes_to", "_quoted",
    )

    def __init__(self, in_json: bool) -> None:
        self._in_json = in_json
        self._groups: Dict[str, List[str]] = {}
        self._known: Dict[str, _Known] = {}
        self._longest = 0
        self._first: Set[str] = set()
        self._starts: Optional[Pattern[str]] = None
        self._short: List[int] = []  # lengths under _HEAD that placeholders have; originals are longer
        self._size = 0
        self._originals = 0
        # The last run of backslashes seen, so a long one is not counted again at every position.
        self._run_start = self._run_end = -1
        # How far the quotes of a JSON document were counted, and whether a string is open there.
        self._quotes_to = 0
        self._quoted = False

    def update(self, entries: Dict[str, str]) -> "_KnownValues":
        """Take in the entries stored since the last call."""
        if self._size == len(entries):
            return self
        added: List[_Known] = []
        for placeholder, original in itertools.islice(entries.items(), self._size, None):
            if placeholder:
                added.append(_Known(placeholder, None))
            if _is_searchable(original):
                self._originals += 1
                text = _json_escape(original) if self._in_json else original
                added.append(_Known(text, placeholder, _is_word(original[0]), _is_word(original[-1])))
        self._size = len(entries)
        added.sort(key=lambda known: known.text)
        for head, group in itertools.groupby(added, key=lambda known: known.text[:_HEAD]):
            self._add(self._groups.setdefault(head, []), group)
        return self

    def _add(self, keys: List[str], added: Iterable[_Known]) -> None:
        """File sorted strings that share a head, then link them and the longer keys that start with one of them."""
        fresh: List[int] = []
        for known in added:
            text = known.text
            at = bisect.bisect_right(keys, text)
            same = self._known.get(text)
            if same is None:
                self._known[text] = known
                keys.insert(at, text)
                fresh.append(at)
            elif known.placeholder is None and same.placeholder is not None:
                # An original that reads like a placeholder: the placeholder stays.
                same.placeholder = None
                if not fresh or fresh[-1] != at - 1:
                    fresh.append(at - 1)
            self._longest = max(self._longest, len(text))
            if text[0] not in self._first:
                self._first.add(text[0])
                self._starts = None
            if len(text) < _HEAD and len(text) not in self._short:
                self._short.append(len(text))
                self._short.sort(reverse=True)

        done = 0
        for nth, start in enumerate(fresh):
            if start < done:
                continue
            # The new keys that the current one starts with, each with the end of its range.
            around: List[Tuple[_Known, int]] = []
            done = self._end_of_start(keys, start)
            for at in range(start, done):
                known = self._known[keys[at]]
                while around and around[-1][1] <= at:
                    around.pop()
                if nth < len(fresh) and fresh[nth] == at:
                    nth += 1
                    known.link(self._longest_start(keys, at, known.text))
                    around.append((known, self._end_of_start(keys, at)))
                    continue
                nearest = around[-1][0]
                known.link(known.prefix if known.prefix is not None and known.prefix.size > nearest.size else nearest)

    @staticmethod
    def _end_of_start(keys: List[str], at: int) -> int:
        """Where the keys that start with the one at ``at`` end: they stand right after it."""
        text = keys[at]
        low, high = at + 1, len(keys)
        while low < high:
            middle = (low + high) // 2
            if keys[middle].startswith(text):
                low = middle + 1
            else:
                high = middle
        return low

    def _longest_start(self, keys: List[str], count: int, text: str) -> Optional[_Known]:
        """The longest key that ``text`` starts with, when ``count`` keys do not sort after it."""
        if not count:
            return None
        last = keys[count - 1]
        known: Optional[_Known] = self._known[last]
        if known is None or text.startswith(last):
            return known
        if known.prefix is None:
            return None
        common = _common_start(last, text)
        while known is not None and known.size > common:
            known = known.jump if known.jump is not None and known.jump.size > common else known.prefix
        return known

    def _in_escape(self, text: str, at: int) -> bool:
        """Whether the character at ``at`` comes right after a backslash that starts an escape."""
        start = at
        while start > 0 and text[start - 1] == "\\":
            start -= 1
            if start == self._run_end:
                start = self._run_start
                break
        if start == at:
            return False
        self._run_start, self._run_end = start, at - 1
        return (at - start) % 2 == 1

    def _in_string(self, text: str, at: int) -> bool:
        """Whether the character at ``at`` is inside a string of the JSON document. Asked from left to right."""
        while self._quotes_to < at:
            quote = _QUOTES.search(text, self._quotes_to)
            if quote is None or quote.start() >= at:
                self._quotes_to = at
                break
            self._quotes_to = quote.end()
            if quote.group() == '"':
                self._quoted = not self._quoted
        return self._quoted

    def _at(self, text: str, at: int) -> Optional[_Known]:
        """The longest known string that stands at ``at``.

        An original must not be cut out of a longer word or number, nor start
        inside an escape, nor stand outside the strings of a JSON document, where
        only a number could be. All originals that match at one position begin
        with the same character, so when one cannot start there, none can.
        """
        for size in (_HEAD, *self._short):
            keys = self._groups.get(text[at : at + size])
            if keys is None:
                continue
            rest = text[at : at + self._longest]
            known = self._longest_start(keys, bisect.bisect_right(keys, rest), rest)
            if known is not None and known.placeholder is not None:
                stop = at + known.size
                if (self._in_json and (self._in_escape(text, at) or not self._in_string(text, at))) or (
                    known.word_start and at and _is_word(text[at - 1]) and not _after_escape(text, at)
                ):
                    known = known.token
                elif known.word_end and stop < len(text) and _is_word(text[stop]):
                    known = known.open
            if known is not None:
                return known
        return None

    def hide(self, text: str) -> str:
        if not self._originals:
            return text
        starts = self._starts
        if starts is None:
            starts = self._starts = re.compile("[" + "".join(map(re.escape, sorted(self._first))) + "]")
        self._run_start = self._run_end = -1
        self._quotes_to = 0
        self._quoted = False
        out: List[str] = []
        cursor = 0
        match = starts.search(text)
        while match is not None:
            at = match.start()
            known = self._at(text, at)
            if known is not None and known.placeholder is not None:
                out.append(text[cursor:at] + known.placeholder)
                cursor = at + known.size
            match = starts.search(text, at + 1 if known is None else at + known.size)
        return "".join(out) + text[cursor:] if out else text


class _Lock:
    """A lock that a copied or pickled vault can carry: the copy gets its own."""

    __slots__ = ("_lock",)

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def __enter__(self) -> None:
        self._lock.acquire()

    def __exit__(self, *_exc: Any) -> None:
        self._lock.release()

    def __reduce__(self) -> Tuple[Any, ...]:
        return _Lock, ()


#: Members in which the APIs of model providers read a fixed word. A password
#: that is such a word (``assistant``, ``required``) must not replace it, or the
#: provider rejects the request (FRS-1 §11).
_FIXED_WORDS = frozenset({"role", "type", "status", "tool_choice", "truncation"})


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def is_json_document(text: str) -> bool:
    """True when ``text`` is a complete JSON object or array."""
    if text.lstrip(_JSON_WHITESPACE)[:1] not in ("{", "["):
        return False
    try:
        _json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return False
    return True


def build_json_aware_restore(entries: Sequence[Tuple[str, str]]) -> Callable[[str], str]:
    """:func:`build_restore`, except that a string which is a JSON object or array
    (tool-call arguments, JSON-mode output) gets its originals JSON-escaped, so it
    is still valid JSON with the same structure after the restore."""
    if not entries:
        return lambda text: text
    plain = build_restore(entries)
    escaped: List[Callable[[str], str]] = []

    def restore_text(text: str) -> str:
        restored = plain(text)
        if restored == text or not is_json_document(text):
            return restored
        if not escaped:
            escaped.append(build_restore(escape_entries_for_json(entries)))
        return escaped[0](text)

    return restore_text


def _format_type(value: Any) -> Any:
    if isinstance(value, Mapping):
        return value.get("type")
    return getattr(value, "type", None)


def _field(value: Any, name: str) -> Any:
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


def requests_json_output(request: Any) -> bool:
    """Whether a model request asks for JSON output, so the answer text is JSON.

    OpenAI ``response_format`` (Chat Completions) or ``text.format`` (Responses),
    Anthropic ``output_config.format`` or the beta ``output_format``.
    """
    if request is None:
        return False
    openai = (_format_type(_field(request, "response_format")), _format_type(_field(_field(request, "text"), "format")))
    anthropic = (_format_type(_field(_field(request, "output_config"), "format")), _format_type(_field(request, "output_format")))
    return any(kind in ("json_object", "json_schema") for kind in openai) or "json_schema" in anthropic


class StreamRestorer:
    """Restores placeholders in a stream, even when one is split across chunks.

    The restorer holds back the longest suffix of what it has buffered that could
    still turn out to be the start of a placeholder. Everything before that is
    safe to emit immediately, so a token streamed as ``[FR_EMA`` + ``IL_ab…]``
    is still restored exactly once.

    ``json=True`` is for a stream whose text is JSON (tool-call arguments,
    partial tool input, JSON-mode output): the originals go in JSON-escaped, so
    the assembled text stays valid JSON and a restored value cannot add or
    replace fields in it.
    """

    __slots__ = ("_restore", "_placeholders", "_buffer")

    def __init__(self, entries: Sequence[Tuple[str, str]], *, json: bool = False) -> None:
        if json:
            entries = escape_entries_for_json(entries)
        self._restore = build_restore(entries)
        self._placeholders = [placeholder for placeholder, _ in entries]
        self._buffer = ""

    def _pending_prefix_length(self) -> int:
        keep = 0
        for placeholder in self._placeholders:
            limit = min(len(self._buffer), len(placeholder) - 1)
            for length in range(limit, keep, -1):
                if self._buffer.endswith(placeholder[:length]):
                    keep = length
                    break
        return keep

    def push(self, chunk: str) -> str:
        """Feed a chunk; get back the text that is safe to display now."""
        self._buffer += chunk
        keep = self._pending_prefix_length()
        cut = len(self._buffer) - keep
        emit, self._buffer = self._buffer[:cut], self._buffer[cut:]
        return self._restore(emit)

    def flush(self) -> str:
        """Emit whatever is still held back once the stream ends."""
        out = self._restore(self._buffer)
        self._buffer = ""
        return out

    @property
    def pending(self) -> bool:
        """Whether text is held back waiting for the rest of a placeholder."""
        return bool(self._buffer)


class Vault:
    """A reversible redactor: ``redact`` mints placeholders, ``restore`` undoes it.

    The same value always maps to the same placeholder within one vault, so
    references survive a round trip: "email the address in message 1" still works
    after redaction. A value the vault holds is also hidden where no detector would
    recognise it: after ``password: hunter2xyz``, a later ``I set it to hunter2xyz``
    is covered as well. That takes an exact match of 8 characters or more, or of 6
    or 7 that are not all letters. Numbers and member names stay as they are.

    Threads may share a vault: calls that redact run one after the other.
    """

    __slots__ = (
        "options", "_detectors", "_allow", "_match_key", "_format", "_key",
        "_by_value", "_by_placeholder", "_counts", "_known", "_lengths", "_ends", "_lock",
    )

    def __init__(
        self,
        options: Union[Options, Mapping[str, Any], None] = None,
        *,
        placeholder: Optional[PlaceholderFn] = None,
        placeholder_style: str = "opaque",
        placeholder_key: Union[str, bytes, None] = None,
        **overrides: Any,
    ) -> None:
        """``placeholder_key`` makes opaque placeholders deterministic: every vault
        with the same key gives a value the same placeholder, so a conversation
        redacted again on each turn keeps its text and the provider's prompt
        cache. Each vault still restores only the values it redacted."""
        if placeholder_style not in ("opaque", "readable"):
            raise ValueError("placeholder_style must be 'opaque' or 'readable'")
        if placeholder_key is not None:
            if isinstance(placeholder_key, str):
                placeholder_key = placeholder_key.encode("utf-8")
            if not isinstance(placeholder_key, (bytes, bytearray)) or not placeholder_key:
                raise TypeError("placeholder_key must be a non-empty str or bytes")
        self._key: Optional[bytes] = bytes(placeholder_key) if placeholder_key is not None else None
        self.options = Options.coerce(options, **overrides)
        self._detectors = resolve_detectors(self.options)
        self._allow = allow_matcher(self.options)
        self._match_key = key_matcher(self.options)
        self._format: PlaceholderFn = placeholder or (
            _readable_placeholder if placeholder_style == "readable" else _opaque_placeholder
        )
        self._by_value: Dict[str, str] = {}
        self._by_placeholder: Dict[str, str] = {}
        self._counts: Dict[str, int] = {}
        # The stored values, ready to be found in text: as they are, and as JSON writes them.
        self._known = (_KnownValues(False), _KnownValues(True))
        # How long the placeholders are, by the character they start with, and the
        # characters they end with: enough to skip nearly every other text.
        self._lengths: Dict[str, Set[int]] = {}
        self._ends: Set[str] = set()
        self._lock = _Lock()

    # -- minting ------------------------------------------------------------ #

    def _placeholder_at(self, text: str, at: int) -> int:
        """The length of the longest placeholder that stands at ``at``, or 0."""
        return max(
            (
                length for length in self._lengths.get(text[at], ())
                if text[at + length - 1 : at + length] in self._ends and text[at : at + length] in self._by_placeholder
            ),
            default=0,
        )

    def _mint(self, captured: str, detector_id: str) -> str:
        """The placeholder for a captured value.

        Text that went through this vault before can hold its placeholders. One
        inside a new original would come back from a restore as it is, so they
        stay in the text and only the pieces around them are stored, once all
        are found: a piece may get a placeholder that the rest of the value reads like.
        """
        if not any(start in captured for start in self._lengths):
            return self._store(captured, detector_id)
        parts: List[str] = []
        start = at = 0
        while at < len(captured):
            length = self._placeholder_at(captured, at)
            if not length:
                at += 1
                continue
            parts += captured[start:at], captured[at : at + length]
            start = at = at + length
        if not start:
            return self._store(captured, detector_id)
        parts.append(captured[start:])
        # Pieces and placeholders take turns.
        return "".join(self._store(part, detector_id) if part and i % 2 == 0 else part for i, part in enumerate(parts))

    def _store(self, value: str, detector_id: str) -> str:
        existing = self._by_value.get(value)
        if existing is not None:
            return existing
        index = self._counts.get(detector_id, 0) + 1
        self._counts[detector_id] = index
        if self._key is not None and self._format is _opaque_placeholder:
            placeholder = f"[FR_{detector_id.upper()}_{_keyed_token(self._key, detector_id, value)}]"
        else:
            placeholder = self._format(detector_id, index)
        collision = self._by_placeholder.get(placeholder)
        if collision is not None and collision != value:
            raise ValueError(f"Placeholder generator produced a duplicate token for {detector_id}.")
        self._by_value[value] = placeholder
        self._by_placeholder[placeholder] = value
        if placeholder:
            self._lengths.setdefault(placeholder[0], set()).add(len(placeholder))
            self._ends.add(placeholder[-1])
        return placeholder

    def _scan(self, text: str) -> List[Hit]:
        return scan_string(text, self._detectors, self._allow, self.options)

    def _redact_str(self, text: str) -> str:
        hits = self._scan(text)
        if not hits:
            return text
        # A value captured from JSON text is stored decoded, so restoring it into
        # JSON escapes it exactly once and restoring it into prose gives the value.
        json_text = is_json_document(text)
        out: List[str] = []
        cursor = 0
        for hit in hits:
            out.append(text[cursor : hit.start])
            # Only the secret becomes a placeholder; a key name, scheme or quotes
            # around it stay, so ``DB_PASSWORD=...`` keeps its name (SPEC section 11).
            keep = getattr(hit.detector, "keep", None)
            kept = keep(hit.value) if keep is not None else None
            prefix, suffix = kept if kept is not None else ("", "")
            value = hit.value[len(prefix) : len(hit.value) - len(suffix)]
            if json_text:
                decoded = _decode_json_string_content(value)
                if decoded is not None:
                    value = decoded
            out.append(prefix + self._mint(value, hit.detector.id) + suffix)
            cursor = hit.end
        out.append(text[cursor:])
        return "".join(out)

    # -- public API --------------------------------------------------------- #

    def redact(self, value: Any) -> Any:
        """Replace every secret with a stable placeholder, remembering the mapping."""
        def replace(text: str) -> Optional[str]:
            return None if self._allow(text) else self._mint(text, "sensitive_key")

        with self._lock:
            return self._hide_known(map_graph(value, self._redact_str, SensitiveRule(self._match_key, replace)))

    def _hide_known(self, value: Any) -> Any:
        """Replace the values the vault already holds, looking for nothing new.

        Code that redacts one request in several calls runs this over the result,
        so a value found in a later part is hidden in the earlier ones too.
        """
        if not self._by_placeholder:
            return value
        plain, in_json = self._known

        def hide(text: str) -> str:
            return (in_json if is_json_document(text) else plain).update(self._by_placeholder).hide(text)

        rule = SensitiveRule(
            matches=lambda _key: False,
            replace=lambda _text: None,
            leaves=lambda key, text: key in _FIXED_WORDS and text in self._by_value,
        )
        with self._lock:
            return map_graph(value, hide, rule)

    def restore(self, value: Any) -> Any:
        """Put the originals back into any text or structure.

        A string that is a JSON object or array gets the originals JSON-escaped.
        """
        restorer = build_json_aware_restore(list(self._by_placeholder.items()))
        return map_graph(value, restorer)

    def stream(self, *, json: bool = False) -> StreamRestorer:
        """A restorer for streamed output, safe across chunk boundaries.

        Pass ``json=True`` when the streamed text is JSON, such as tool-call
        arguments.
        """
        return StreamRestorer(list(self._by_placeholder.items()), json=json)

    def entries(self) -> List[Tuple[str, str]]:
        """The placeholder → original pairs minted so far."""
        return list(self._by_placeholder.items())

    def __len__(self) -> int:
        return len(self._by_placeholder)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Vault entries={len(self._by_placeholder)}>"


class Session:
    """A conversation-scoped vault for chat and agent loops.

    One session keeps one vault, so the same value maps to the same placeholder
    across every turn. Mask the user's message on the way in, restore the model's
    answer on the way out; it is model-agnostic and synchronous, and the cost
    disappears next to inference.
    """

    __slots__ = ("_options", "_kwargs", "_vault")

    def __init__(
        self,
        options: Union[Options, Mapping[str, Any], None] = None,
        **kwargs: Any,
    ) -> None:
        self._options = options
        self._kwargs = kwargs
        self._vault = Vault(options, **kwargs)

    @property
    def vault(self) -> Vault:
        """The underlying placeholder ↔ original map."""
        return self._vault

    def redact(self, value: Any) -> Any:
        """Mask a message before it reaches the model."""
        return self._vault.redact(value)

    def restore(self, value: Any) -> Any:
        """Restore the model's reply before showing it to the user."""
        return self._vault.restore(value)

    def redact_messages(self, messages: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
        """Mask a whole ``[{"role": …, "content": …}]`` chat array in one call."""
        return self._vault.redact([dict(message) for message in messages])

    def stream(self, *, json: bool = False) -> StreamRestorer:
        """A restorer for a streamed reply; ``json=True`` when the text is JSON."""
        return self._vault.stream(json=json)

    def reset(self) -> None:
        """Start a fresh conversation — a new vault, no carried-over mappings."""
        self._vault = Vault(self._options, **self._kwargs)

    def __len__(self) -> int:
        return len(self._vault)


def restore(value: Any, source: Union[Vault, Mapping[str, str], Sequence[Tuple[str, str]]]) -> Any:
    """Put originals back using a vault, a mapping, or placeholder → value pairs.

    A string that is a JSON object or array gets the originals JSON-escaped.
    """
    if isinstance(source, Vault):
        entries = source.entries()
    elif isinstance(source, Mapping):
        entries = list(source.items())
    else:
        entries = list(source)
    if not entries:
        return value
    return map_graph(value, build_json_aware_restore(entries))
