"""JSON held in text: a log line, a request body, a file.

A mask is not a JSON number, so where one takes the place of a number it needs
quotes, or the text around it stops being JSON (SPEC section 7).
"""

from __future__ import annotations

import json as _json
import re
from typing import Any, Callable, NamedTuple, Optional, Tuple

JSON_WHITESPACE = " \t\n\r"

_NUMBER = re.compile(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_WHOLE_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_NUMBER_CHARS = frozenset("0123456789+-.eE")
#: No JSON number worth masking is longer; it bounds the look back from each finding.
_LONGEST_NUMBER = 64


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def is_json_document(text: str) -> bool:
    """True when ``text`` is a complete JSON object or array."""
    if text.lstrip(JSON_WHITESPACE)[:1] not in ("{", "["):
        return False
    try:
        _json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return False
    return True


class JsonNumber(NamedTuple):
    start: int
    end: int
    #: The quote that opens and closes a string here: ``"``, or ``\"`` in JSON inside a string.
    quote: str


def json_number_at(
    text: str, at: int, in_array: Optional[Callable[[int], bool]] = None
) -> Optional[JsonNumber]:
    """The bare number that holds position ``at``, when it is the value of a JSON
    member (``"pan": 4111...`` before ``,``, ``}`` or ``]``) or the first element
    of an array that is. With ``in_array``, any array element counts, when that
    callback says the position is in one."""
    start = at
    while start > 0 and text[start - 1] in _NUMBER_CHARS:
        if at - start >= _LONGEST_NUMBER:
            return None
        start -= 1
    match = _NUMBER.match(text, start)
    if match is None or match.end() <= at:
        return None
    end = match.end()
    following = end
    while following < len(text) and text[following] in JSON_WHITESPACE:
        following += 1
    if following >= len(text) or text[following] not in ",}]":
        return None
    before = start - 1
    while before >= 0 and text[before] in JSON_WHITESPACE:
        before -= 1
    previous = text[before] if before >= 0 else ""
    while before >= 0 and (text[before] == "[" or text[before] in JSON_WHITESPACE):
        before -= 1
    if before >= 0 and text[before] == ":":
        before -= 1
        while before >= 0 and text[before] in JSON_WHITESPACE:
            before -= 1
        if before < 0 or text[before] != '"':
            return None
        if before < 1 or text[before - 1] != "\\":
            return JsonNumber(start, end, '"')
        return None if before >= 2 and text[before - 2] == "\\" else JsonNumber(start, end, '\\"')
    if previous in ("[", ",") and in_array is not None and in_array(start):
        return JsonNumber(start, end, '"')
    return None


class ArrayPositions:
    """An ``in_array`` for :func:`json_number_at`: the text is a JSON document and
    the position is outside its strings. Ask from left to right; the text is
    parsed at most once, and only when a number after ``[`` or ``,`` was found."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._document: Optional[bool] = None
        self._scanned = 0
        self._in_string = False

    def __call__(self, start: int) -> bool:
        if self._document is None:
            self._document = is_json_document(self._text)
        if not self._document:
            return False
        text = self._text
        index = self._scanned
        while index < start:
            if text[index] == '"':
                self._in_string = not self._in_string
            elif self._in_string and text[index] == "\\":
                index += 1
            index += 1
        self._scanned = index
        return not self._in_string


def is_json_number(text: str) -> bool:
    """Whether ``text`` can stand in JSON without quotes, as a surrogate number can."""
    return _WHOLE_NUMBER.fullmatch(text) is not None


def end_of_json_number(
    text: str, start: int, end: int, keep: Callable[[str], Optional[Tuple[str, str]]]
) -> int:
    """An unquoted value runs up to white space, a quote or a comma, so in
    ``{"password":12345678}`` it takes the bracket along. Where what comes before
    the brackets is the number of a JSON member, the finding ends with it."""
    # JSON inside a string: the quote that closes the string came along too.
    brackets = end - 1 if text[end - 1] == '"' else end
    cut = brackets
    while cut > start and text[cut - 1] in "}]":
        cut -= 1
    if cut == brackets:
        return end
    kept = keep(text[start:cut])
    if kept is None:
        return end
    at = start + len(kept[0])
    number = json_number_at(text, at)
    return cut if number is not None and number.start == at and number.end == cut else end
