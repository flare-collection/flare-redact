"""Logging integration: a filter for structured logs, a formatter for tracebacks.

Two tools, because one is not enough:

* :class:`RedactingFilter` rewrites ``record.msg`` and ``record.args`` before any
  handler sees them. It is cheap, it keeps structured fields structured, and it
  protects every handler on the logger at once.
* :class:`RedactingFormatter` wraps another formatter and redacts the final
  string. A traceback is only rendered at format time, and a secret passed to a
  function that raised is *in* that traceback — a filter alone cannot see it.

Use the filter for normal logs and add the formatter to any handler that renders
exceptions. Both share one compiled policy, so they agree on what is sensitive.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Optional, Sequence, Union

from .engine import Options, Policy, compile_policy

__all__ = ["RedactingFilter", "RedactingFormatter", "install"]


class RedactingFilter(logging.Filter):
    """A ``logging.Filter`` that redacts the record before it is emitted.

    The record is modified in place and always passes, so the message still gets
    logged — with the secret gone. Attach it to a *logger* (not a handler) so
    every handler downstream is covered.

    When an argument is something the engine does not walk (a dataclass, an
    exception, bytes, an object with its own ``__str__``), the message is
    rendered first and the text redacted, since that object only becomes text
    when the record is formatted.

        logging.getLogger().addFilter(RedactingFilter(enable=["pii"]))
    """

    def __init__(
        self,
        options: Union[Options, Mapping[str, Any], Policy, None] = None,
        *,
        extra_attributes: Sequence[str] = (),
        **overrides: Any,
    ) -> None:
        super().__init__()
        self.policy = options if isinstance(options, Policy) else compile_policy(options, **overrides)
        #: Additional ``record`` attributes to redact. Fields from ``extra={...}``
        #: are always redacted; list here any a library sets in another way.
        self.extra_attributes = tuple(extra_attributes)

    def filter(self, record: logging.LogRecord) -> bool:
        if _walkable(record.msg) and _walkable(record.args):
            if isinstance(record.msg, str):
                record.msg = self.policy.redact_str(record.msg)
            elif record.msg is not None:
                record.msg = self.policy.redact(record.msg)
            if record.args:
                record.args = self.policy.redact(record.args)
        else:
            # A dataclass, an exception, a URL, bytes: anything the engine does
            # not walk is only turned into text when the record is formatted,
            # after this filter has run. Render the message now, exactly as a
            # formatter would, and redact that text.
            record.msg = self.policy.redact_str(_render(record))
            record.args = ()

        if getattr(record, "exc_text", None):
            record.exc_text = self.policy.redact_str(record.exc_text)

        # Fields passed with ``extra={...}`` (and any listed in
        # ``extra_attributes``) are redacted together as one mapping, so the
        # key-name rule applies: ``extra={"password": "..."}`` is masked even
        # though its value looks like any other word.
        names = [n for n in vars(record) if n not in _STANDARD_ATTRIBUTES]
        names += [n for n in self.extra_attributes if n not in names]
        fields = {n: getattr(record, n) for n in names if getattr(record, n, None) is not None}
        if fields:
            clean = self.policy.redact(fields)
            for name in fields:
                if name in clean:
                    setattr(record, name, clean[name])
                else:
                    delattr(record, name)

        return True


_SCALARS = (bool, int, float, complex, type(None))

# What a LogRecord carries on its own; everything else came from ``extra``.
_STANDARD_ATTRIBUTES = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {
    "message",
    "asctime",
    "taskName",
}


def _walkable(value: Any, seen: Optional[set] = None) -> bool:
    """True when ``Policy.redact`` rewrites every string ``value`` prints."""
    if isinstance(value, (str, _SCALARS)):
        return True
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        seen = set() if seen is None else seen
        if id(value) in seen:
            return True
        seen.add(id(value))
        if isinstance(value, Mapping):
            return all(_walkable(key, seen) and _walkable(item, seen) for key, item in value.items())
        return all(_walkable(item, seen) for item in value)
    return False


def _render(record: logging.LogRecord) -> str:
    try:
        return record.getMessage()
    except Exception:
        # The format string and the arguments do not match. logging would print
        # both raw from handleError, so put them into one string to redact.
        try:
            return f"{record.msg} {record.args!r}"
        except Exception:
            return "[REDACTION FAILED]"


class RedactingFormatter(logging.Formatter):
    """Wraps another formatter and redacts everything it produces.

    This is the backstop: it sees the rendered message, the traceback and any
    custom formatting, so nothing reaches the handler unredacted. It costs a scan
    of the formatted string per record, which is why the filter handles the
    common path and this handles the handlers that render exceptions.
    """

    def __init__(
        self,
        inner: Optional[logging.Formatter] = None,
        options: Union[Options, Mapping[str, Any], Policy, None] = None,
        **overrides: Any,
    ) -> None:
        super().__init__()
        self._inner = inner or logging.Formatter()
        self.policy = options if isinstance(options, Policy) else compile_policy(options, **overrides)

    def format(self, record: logging.LogRecord) -> str:
        return self.policy.redact_str(self._inner.format(record))


def install(
    logger: Optional[logging.Logger] = None,
    options: Union[Options, Mapping[str, Any], Policy, None] = None,
    *,
    formatter: bool = True,
    **overrides: Any,
) -> RedactingFilter:
    """Protect a logger in one line.

        import flare_redact.log as flare_log
        flare_log.install(enable=["pii"])

    Adds a :class:`RedactingFilter` to ``logger`` (the root logger by default)
    and, unless ``formatter=False``, wraps each of its handlers' formatters so
    tracebacks are covered too. Returns the filter, so you can remove it again.
    """
    target = logger or logging.getLogger()
    policy = options if isinstance(options, Policy) else compile_policy(options, **overrides)
    redacting_filter = RedactingFilter(policy)
    target.addFilter(redacting_filter)
    if formatter:
        for handler in target.handlers:
            if isinstance(handler.formatter, RedactingFormatter):
                continue
            handler.setFormatter(RedactingFormatter(handler.formatter, policy))
    return redacting_filter
