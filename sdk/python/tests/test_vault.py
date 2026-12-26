"""Reversible redaction: placeholders, restoration and streaming."""

from __future__ import annotations

import copy
import json
import sys
import threading
import time
import unittest
from types import SimpleNamespace

import flare_redact as fr
from flare_redact import Vault
from flare_redact.integrations import wrap_anthropic, wrap_openai


class VaultTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        vault = fr.create_vault()
        redacted = vault.redact("write to ada@example.com today")
        self.assertNotIn("ada@example.com", redacted)
        self.assertEqual(vault.restore(redacted), "write to ada@example.com today")

    def test_same_value_gets_the_same_placeholder(self) -> None:
        vault = fr.create_vault()
        redacted = vault.redact("ada@example.com and ada@example.com")
        placeholders = set(redacted.replace(" and ", " ").split())
        self.assertEqual(len(placeholders), 1)
        self.assertEqual(len(vault), 1)

    def test_opaque_placeholders_carry_no_counter(self) -> None:
        first = fr.create_vault().redact("ada@example.com")
        second = fr.create_vault().redact("ada@example.com")
        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("[FR_EMAIL_"))

    def test_readable_placeholders_are_numbered(self) -> None:
        vault = fr.create_vault(placeholder_style="readable")
        self.assertEqual(vault.redact("ada@example.com"), "[EMAIL_1]")

    def test_custom_placeholder_generator(self) -> None:
        vault = fr.create_vault(placeholder=lambda detector, index: f"<<{detector}:{index}>>")
        self.assertEqual(vault.redact("ada@example.com"), "<<email:1>>")

    def test_duplicate_placeholders_are_rejected(self) -> None:
        vault = fr.create_vault(placeholder=lambda _detector, _index: "[SAME]")
        with self.assertRaises(ValueError):
            vault.redact("ada@example.com and grace@example.org")

    def test_restores_structures(self) -> None:
        vault = fr.create_vault()
        redacted = vault.redact({"to": ["ada@example.com"], "password": "hunter2"})
        self.assertEqual(
            vault.restore(redacted),
            {"to": ["ada@example.com"], "password": "hunter2"},
        )

    def test_module_level_restore_accepts_a_mapping(self) -> None:
        self.assertEqual(fr.restore("hello [X]", {"[X]": "world"}), "hello world")

    def test_longer_placeholders_win(self) -> None:
        restore = fr.build_restore([("[A]", "short"), ("[AB]", "long")])
        self.assertEqual(restore("[AB] [A]"), "long short")


class SessionTest(unittest.TestCase):
    def test_placeholders_are_stable_across_turns(self) -> None:
        session = fr.create_session(placeholder_style="readable")
        first = session.redact("my email is ada@example.com")
        second = session.redact("send it to ada@example.com again")
        self.assertIn("[EMAIL_1]", first)
        self.assertIn("[EMAIL_1]", second)

    def test_reset_starts_a_new_conversation(self) -> None:
        session = fr.create_session()
        session.redact("ada@example.com")
        self.assertEqual(len(session), 1)
        session.reset()
        self.assertEqual(len(session), 0)

    def test_redact_messages(self) -> None:
        session = fr.create_session(placeholder_style="readable")
        messages = session.redact_messages([
            {"role": "user", "content": "mail ada@example.com"},
        ])
        self.assertEqual(messages[0]["content"], "mail [EMAIL_1]")


class StreamRestoreTest(unittest.TestCase):
    def test_restores_a_placeholder_split_across_chunks(self) -> None:
        session = fr.create_session(placeholder_style="readable")
        session.redact("ada@example.com")
        restorer = session.stream()
        out = restorer.push("reply to [EMA")
        out += restorer.push("IL_1] soon")
        out += restorer.flush()
        self.assertEqual(out, "reply to ada@example.com soon")

    def test_emits_text_that_cannot_be_a_placeholder_immediately(self) -> None:
        session = fr.create_session(placeholder_style="readable")
        session.redact("ada@example.com")
        restorer = session.stream()
        self.assertEqual(restorer.push("hello there"), "hello there")

    def test_flush_is_idempotent(self) -> None:
        restorer = fr.create_vault().stream()
        self.assertEqual(restorer.push("plain"), "plain")
        self.assertEqual(restorer.flush(), "")
        self.assertEqual(restorer.flush(), "")


class KnownValuesTest(unittest.TestCase):
    """A stored value is hidden where no detector would see it (SPEC section 11)."""

    def test_across_calls(self) -> None:
        vault = Vault()
        self.assertEqual(vault.redact("I set it to hunter2xyz"), "I set it to hunter2xyz")
        first = vault.redact("my password: hunter2xyz")
        token = vault.entries()[0][0]
        self.assertEqual(first, f"my password: {token}")
        again = vault.redact({"note": ["I set it to hunter2xyz.", first]})
        self.assertEqual(again, {"note": [f"I set it to {token}.", first]})
        self.assertEqual(vault.restore(again)["note"][0], "I set it to hunter2xyz.")

    def test_edges_and_length(self) -> None:
        vault = Vault(only=["email"])
        vault.redact([{"password": "hunter2xyz"}, {"password": "a" * 8192}, {"password": "b" * 8193}])
        for text in ("hunter2xyza", "Zhunter2xyz", "hunter2xyz_", "9hunter2xyz", "b" * 8193):
            self.assertEqual(vault.redact(text), text)
        # Many languages write a value and their own words together.
        for text in ("hunter2xyz\ub85c", "\u8bbe\u4e3ahunter2xyz\u4e86", "hunter2xyz\u00e9", "\U0001f511hunter2xyz\U0001f511", "/hunter2xyz/", "done:\\nhunter2xyz", "a" * 8192):
            self.assertNotEqual(vault.redact(text), text)
            self.assertEqual(vault.restore(vault.redact(text)), text)

    def test_wrapped_request_fields(self) -> None:
        # The system prompt is redacted after the messages.
        seen = {}

        class Messages:
            def create(self, **kwargs):
                seen.update(kwargs)
                return {"content": []}

        wrap_anthropic(SimpleNamespace(messages=Messages())).messages.create(
            messages=[{"role": "user", "content": "use hunter2xyz"}], system="password: hunter2xyz"
        )
        self.assertNotIn("hunter2xyz", str(seen))

    def test_wrapped_user_and_metadata(self) -> None:
        seen = {}

        class Completions:
            def create(self, **kwargs):
                seen.update(kwargs)
                return {"choices": []}

        client = SimpleNamespace(chat=SimpleNamespace(completions=Completions()))
        wrap_openai(client).chat.completions.create(
            model="x", messages=[{"role": "user", "content": "hi ada@example.com"}], user="ada@example.com",
            safety_identifier="ada@example.com", metadata={"owner": "ada@example.com"}, temperature=None,
        )
        self.assertNotIn("ada@example.com", str(seen))
        self.assertIn("temperature", seen)

    def test_captured_around_a_placeholder(self) -> None:
        vault = Vault(enable=["pii"])
        for text in ("My token: +49 151 23456789! Call it.", '{"token":"+49 151 23456789\\n!"}'):
            twice = vault.redact(vault.redact(text))
            self.assertEqual(vault.restore(twice), text)
            self.assertEqual(vault.redact(twice), twice)

    def test_words_of_the_api_stay(self) -> None:
        session = fr.create_session()
        messages = [
            {"role": "user", "content": "my password: assistant"},
            {"role": "assistant", "tool_calls": [{"id": "c", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
            {"role": "user", "content": "is it still assistant?"},
        ]
        sent = session.redact_messages(messages)
        self.assertEqual(sent[1], messages[1])
        self.assertNotIn("assistant", sent[2]["content"])

    def test_json_numbers_stay(self) -> None:
        vault = Vault()
        text = '{"password":"48291377","total":48291377,"api_key":"ab\\"cd\\\\efgh-12345"}'
        redacted = vault.redact(text)
        self.assertEqual(json.loads(redacted)["total"], 48291377)
        self.assertEqual(vault.restore(redacted), text)

    def test_threads_share_a_session(self) -> None:
        session = fr.create_session()
        batches = [[[f"user{t}x{b}x{i}@example.com" for i in range(20)] for b in range(4)] for t in range(6)]
        errors = []

        def work(mine) -> None:
            try:
                for batch in mine:
                    session.redact([{"mail": mail} for mail in batch])
            except Exception as error:  # noqa: BLE001 - reported below
                errors.append(error)

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-5)
        try:
            threads = [threading.Thread(target=work, args=(mine,)) for mine in batches]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            sys.setswitchinterval(interval)
        self.assertEqual(errors, [])
        for _, original in session.vault.entries():
            self.assertNotIn(original, session.redact(f"x {original} y"))

    def test_a_vault_can_be_copied(self) -> None:
        vault = Vault()
        vault.redact("password: hunter2xyz")
        clone = copy.deepcopy(vault)
        self.assertEqual(clone.restore(clone.redact("hunter2xyz")), "hunter2xyz")
        clone.redact("password: other-secret1")
        self.assertEqual(vault.redact("other-secret1"), "other-secret1")

    def test_storing_many_starts_of_stored_values_stays_fast(self) -> None:
        vault = Vault(only=["email"])
        started = time.perf_counter()
        for numbers in (range(1000, 2000), range(1000), range(3, 0, -1)):
            vault.redact([{"password": "a!" * (4 + number)} for number in numbers])
        self.assertLess(time.perf_counter() - started, 10)
        self.assertEqual(vault.restore(vault.redact("a!" * 1500)), "a!" * 1500)

    def test_cost_does_not_grow_with_the_vault(self) -> None:
        vault = Vault(only=["email"])
        vault.redact([{"password": f"customer-{number:06d}"} for number in range(5000)])
        vault.redact([{"password": "-" * 4000 + "x" + "-" * 4000}])
        text = "customer-x99999 and customer-004999, " * 10_000 + "-" * 100_000
        started = time.perf_counter()
        redacted = vault.redact(text)
        self.assertLess(time.perf_counter() - started, 10)
        self.assertNotIn("customer-004999", redacted)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
