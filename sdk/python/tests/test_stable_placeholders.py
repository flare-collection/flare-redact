"""Placeholders that stay the same across vaults, for prompt caching (SPEC section 11)."""

from __future__ import annotations

import json
import re
import unittest
from types import SimpleNamespace

from flare_redact import Vault
from flare_redact.integrations import wrap_anthropic, wrap_openai

TEXT = "mail ada@example.com and bob@example.com"
PH = re.compile(r"\[FR_EMAIL_[0-9a-f]{24}\]")


class KeyedVaultTest(unittest.TestCase):
    def test_same_key_same_placeholders(self) -> None:
        a = Vault(placeholder_key="key-one-0123456789")
        b = Vault(placeholder_key=b"key-one-0123456789")
        c = Vault(placeholder_key="key-two-0123456789")
        red = a.redact(TEXT)
        self.assertEqual(len(PH.findall(red)), 2)
        self.assertEqual(b.redact(TEXT), red)
        self.assertNotEqual(c.redact(TEXT), red)
        self.assertEqual(a.restore(red), TEXT)
        # A vault restores only what it redacted itself.
        self.assertEqual(Vault(placeholder_key="key-one-0123456789").restore(red), red)
        self.assertNotEqual(Vault().redact(TEXT), Vault().redact(TEXT))

    def test_matches_the_javascript_engine(self) -> None:
        # The same key and value give the same token in every engine; this one
        # comes from createVault({ placeholderKey: 'k'.repeat(16) }) in JS.
        red = Vault(placeholder_key="k" * 16).redact("mail ada@example.com")
        self.assertEqual(red, "mail [FR_EMAIL_%s]" % JS_TOKEN)

    def test_key_is_checked_and_custom_formats_win(self) -> None:
        with self.assertRaises(TypeError):
            Vault(placeholder_key="")
        with self.assertRaises(TypeError):
            Vault(placeholder_key=b"")
        readable = Vault(placeholder_key="k" * 16, placeholder_style="readable")
        self.assertEqual(readable.redact("mail ada@example.com"), "mail [EMAIL_1]")
        own = Vault(placeholder_key="k" * 16, placeholder=lambda d, n: f"<{d}_{n}>")
        self.assertEqual(own.redact("mail ada@example.com"), "mail <email_1>")


class WrappedClientTest(unittest.TestCase):
    def test_wrappers_keep_placeholders_across_calls(self) -> None:
        seen = []

        class Messages:
            def create(self, **kwargs):
                seen.append(json.dumps(kwargs, sort_keys=True))
                return {"content": []}

        turn = {"model": "claude-x", "system": "admin is ada@example.com",
                "messages": [{"role": "user", "content": "ping ada@example.com"}]}
        client = wrap_anthropic(SimpleNamespace(messages=Messages()))
        client.messages.create(**json.loads(json.dumps(turn)))
        client.messages.create(**json.loads(json.dumps(turn)))
        self.assertEqual(seen[1], seen[0])
        self.assertTrue(PH.search(seen[0]))
        wrap_anthropic(SimpleNamespace(messages=Messages())).messages.create(**json.loads(json.dumps(turn)))
        self.assertNotEqual(seen[2], seen[0])
        off = wrap_anthropic(SimpleNamespace(messages=Messages()), stable_placeholders=False)
        off.messages.create(**json.loads(json.dumps(turn)))
        off.messages.create(**json.loads(json.dumps(turn)))
        self.assertNotEqual(seen[4], seen[3])

        sent = []

        class Completions:
            def create(self, **kwargs):
                sent.append(json.dumps(kwargs, sort_keys=True))
                return {"choices": []}

        openai = wrap_openai(SimpleNamespace(chat=SimpleNamespace(completions=Completions())))
        chat = {"model": "gpt-x", "messages": [{"role": "user", "content": "ping ada@example.com"}]}
        openai.chat.completions.create(**json.loads(json.dumps(chat)))
        openai.chat.completions.create(**json.loads(json.dumps(chat)))
        self.assertEqual(sent[1], sent[0])


JS_TOKEN = "8e0f42519dbd99760494db05"

if __name__ == "__main__":
    unittest.main()
