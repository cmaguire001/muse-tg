"""Offline tests for muse-tg: fake Telegram, fake bridge, fake clock.
No token, no network, no Rex. Run: python -m unittest -v"""

import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

import muse_tg
from muse_tg import (AuditLog, Daemon, FileLock, MockBridge, MuseTGError,
                     RexBridge, State, StateStore, TelegramClient,
                     TokenStore, _sha256, _truncate_utf16, _utf16_units,
                     sanitize_pane)

OWNER, CHAT, STRANGER = 111, 222, 999
NOW = 1_800_000_000.0


class FakeTelegram:
    def __init__(self):
        self.messages = []      # (chat_id, text, buttons)
        self.callbacks = []     # (callback_id, text)
        self.cards = []         # (chat_id, card, message_id)
        self.edits = []         # (chat_id, message_id, card)
        self.pins = []
        self._next_message_id = 1000

    def send_message(self, chat_id, text, buttons=None, **kwargs):
        self.messages.append((chat_id, text, buttons))
        self._next_message_id += 1
        return self._next_message_id

    def send_card(self, chat_id, card):
        self._next_message_id += 1
        self.cards.append((chat_id, card, self._next_message_id))
        # Mirror into messages so last_text/pending_buttons keep working:
        # flatten first button row.
        buttons = card.buttons[0] if card.buttons else None
        self.messages.append((chat_id, card.text, buttons))
        return self._next_message_id

    def edit_card(self, chat_id, message_id, card):
        self.edits.append((chat_id, message_id, card))

    def pin_message(self, chat_id, message_id):
        self.pins.append((chat_id, message_id))

    def answer_callback(self, callback_id, text):
        self.callbacks.append((callback_id, text))

    @property
    def last_text(self):
        return self.messages[-1][1]


class Harness:
    def __init__(self, paired=True, pane="chris-pc", paused=False):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.store = StateStore(self.home)
        self.audit = AuditLog(self.home)
        self.telegram = FakeTelegram()
        self.bridge = MockBridge()
        self.clock = [NOW]
        state = State(pane=pane, paused=paused, generation=1)
        if paired:
            state.owner_id, state.chat_id = OWNER, CHAT
        self.store.save(state)
        self.daemon = Daemon(self.store, self.audit, self.telegram,
                             self.bridge, clock=lambda: self.clock[0])
        self.next_id = 1

    def msg(self, text, user=OWNER, chat=CHAT, chat_type="private",
            date=None, **extra):
        message = {"message_id": self.next_id, "date": NOW if date is None else date,
                   "chat": {"id": chat, "type": chat_type},
                   "from": {"id": user, "is_bot": False}, "text": text}
        message.update(extra)
        update = {"update_id": self.next_id, "message": message}
        self.next_id += 1
        return self.daemon.handle_update(update)

    def tap(self, data, user=OWNER, chat=CHAT):
        update = {"update_id": self.next_id, "callback_query": {
            "id": f"cb{self.next_id}", "from": {"id": user, "is_bot": False},
            "data": data,
            "message": {"message_id": 1, "date": NOW,
                        "chat": {"id": chat, "type": "private"},
                        "from": {"id": 555, "is_bot": True}}}}
        self.next_id += 1
        return self.daemon.handle_update(update)

    def pending_buttons(self):
        return self.telegram.messages[-1][2]

    def approve(self):
        return self.tap(self.pending_buttons()[0][1])

    def deny(self):
        return self.tap(self.pending_buttons()[1][1])

    def state(self):
        return self.store.load()


class PairingTest(unittest.TestCase):
    def make_unpaired(self, code="s3cret-code", expires=NOW + 600):
        h = Harness(paired=False, paused=True)
        state = h.state()
        state.pairing_hash = _sha256(code)
        state.pairing_expires = expires
        h.store.save(state)
        return h

    def test_pair_success_then_owner_only(self):
        h = self.make_unpaired()
        h.msg("/start s3cret-code")
        self.assertTrue(h.state().paired)
        self.assertFalse(h.state().paused)
        self.assertTrue(any("Paired" in m[1] for m in h.telegram.messages))
        self.assertEqual(len(h.telegram.pins), 1)  # status card pinned
        self.assertIsNotNone(h.state().status_message_id)
        count = len(h.telegram.messages)
        h.msg("/status", user=STRANGER, chat=333)
        self.assertEqual(len(h.telegram.messages), count)  # stranger silence

    def test_wrong_code_attempts_then_code_dies(self):
        h = self.make_unpaired()
        for _ in range(muse_tg.PAIRING_MAX_ATTEMPTS):
            h.msg("/start wrong")
        h.msg("/start s3cret-code")
        self.assertFalse(h.state().paired)

    def test_expired_code_silent(self):
        h = self.make_unpaired(expires=NOW - 1)
        h.msg("/start s3cret-code")
        self.assertFalse(h.state().paired)
        self.assertEqual(h.telegram.messages, [])

    def test_no_live_code_silent(self):
        h = Harness(paired=False)
        h.msg("/start anything")
        h.msg("hello")
        self.assertEqual(h.telegram.messages, [])

    def test_group_and_forward_and_bot_cannot_pair(self):
        h = self.make_unpaired()
        h.msg("/start s3cret-code", chat_type="group", chat=-100)
        h.msg("/start s3cret-code", forward_origin={"type": "user"})
        self.assertFalse(h.state().paired)


class ApprovalTest(unittest.TestCase):
    def test_text_not_typed_until_approve(self):
        h = Harness()
        h.msg("y")
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("Type into chris-pc?", h.telegram.last_text)
        self.assertIn("Supervisor:", h.telegram.last_text)
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])

    def test_deny_types_nothing(self):
        h = Harness()
        h.msg("rm -rf /")
        h.deny()
        self.assertEqual(h.bridge.sent, [])

    def test_approve_is_single_use_replay_fails(self):
        h = Harness()
        h.msg("y")
        data = h.pending_buttons()[0][1]
        h.tap(data)
        h.tap(data)
        self.assertEqual(len(h.bridge.sent), 1)

    def test_expired_approval_fails(self):
        h = Harness()
        h.msg("y")
        h.clock[0] += muse_tg.APPROVAL_TTL_SECONDS + 1
        h.approve()
        self.assertEqual(h.bridge.sent, [])

    def test_second_text_refused_while_pending(self):
        h = Harness()
        h.msg("first")
        data = h.pending_buttons()[0][1]
        h.msg("second")
        self.assertIn("already pending", h.telegram.last_text)
        h.tap(data)
        self.assertEqual(h.bridge.sent, [("chris-pc", "first")])

    def test_pause_invalidates_pending(self):
        h = Harness()
        h.msg("y")
        data = h.pending_buttons()[0][1]
        h.msg("/pause")
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])
        h.msg("y")
        self.assertIn("Paused", h.telegram.last_text)

    def test_local_unpair_invalidates_pending(self):
        h = Harness()
        h.msg("y")
        data = h.pending_buttons()[0][1]
        state = h.state()  # simulate local CLI unpair while daemon runs
        state.owner_id = state.chat_id = None
        state.paused = True
        state.bump()
        h.store.save(state)
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])

    def test_pane_change_invalidates_pending(self):
        h = Harness()
        h.msg("y")
        data = h.pending_buttons()[0][1]
        state = h.state()
        state.pane = "other-pane"
        state.bump()
        h.store.save(state)
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])

    def test_stranger_cannot_approve_or_send(self):
        h = Harness()
        h.msg("y")
        data = h.pending_buttons()[0][1]
        h.tap(data, user=STRANGER, chat=333)
        h.msg("evil", user=STRANGER, chat=333)
        self.assertEqual(h.bridge.sent, [])
        # Stranger tap must not consume the owner's pending approval.
        h.tap(data)
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])

    def test_refusals(self):
        h = Harness()
        for text in ["line1\nline2", "-rf", "x" * 2000, "  "]:
            h.msg(text)
            self.assertIn("Refusing", h.telegram.last_text, text[:20])
        self.assertEqual(h.bridge.sent, [])

    def test_bridge_failure_no_retry_message(self):
        h = Harness()
        def boom(pane, text):
            raise RuntimeError("delivery uncertain")
        h.bridge.send = boom
        h.msg("y")
        h.approve()
        self.assertIn("Do not resend", h.telegram.last_text)


class CommandTest(unittest.TestCase):
    def test_capture_sanitized_and_cooldown(self):
        h = Harness()
        h.bridge.screen = "\x1b[31mred\x1b[0m prompt [y/n]"
        h.msg("/capture")
        self.assertIn("red prompt", h.telegram.last_text)
        self.assertNotIn("\x1b", h.telegram.last_text)
        h.msg("/capture")
        self.assertIn("cooldown", h.telegram.last_text)

    def test_kill_stops_and_stays_paused(self):
        h = Harness()
        keep = h.msg("/kill")
        self.assertFalse(keep)
        self.assertTrue(h.state().paused)

    def test_unpair_requires_yes(self):
        h = Harness()
        h.msg("/unpair")
        self.assertTrue(h.state().paired)
        h.msg("/unpair yes")
        self.assertFalse(h.state().paired)
        h.msg("/status")
        self.assertIn("Unpaired", h.telegram.last_text)  # silence after

    def test_stale_message_ignored(self):
        h = Harness()
        h.msg("y", date=NOW - muse_tg.MESSAGE_MAX_AGE_SECONDS - 1)
        self.assertEqual(h.telegram.messages, [])
        self.assertEqual(h.bridge.sent, [])

    def test_replayed_update_id_ignored(self):
        h = Harness()
        h.msg("/status")
        count = len(h.telegram.messages)
        update = {"update_id": 1, "message": {
            "message_id": 9, "date": NOW, "chat": {"id": CHAT, "type": "private"},
            "from": {"id": OWNER}, "text": "/status"}}
        h.daemon.handle_update(update)
        self.assertEqual(len(h.telegram.messages), count)

    def test_edited_and_channel_updates_ignored(self):
        h = Harness()
        h.daemon.handle_update({"update_id": 50, "edited_message": {"text": "y"}})
        h.daemon.handle_update({"update_id": 51, "channel_post": {"text": "y"}})
        self.assertEqual(h.telegram.messages, [])


class StorageTest(unittest.TestCase):
    def test_corrupt_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / "state.json").write_text("{not json")
            with self.assertRaises(MuseTGError):
                StateStore(home).load()

    def test_audit_hash_only_no_text(self):
        h = Harness()
        h.msg("secret-command-xyz")
        h.approve()
        raw = (h.home / "audit.jsonl").read_text()
        self.assertNotIn("secret-command-xyz", raw)
        self.assertIn(_sha256("secret-command-xyz"), raw)
        events = [json.loads(line)["event"] for line in raw.splitlines()]
        self.assertIn("approval_created", events)
        self.assertIn("send", events)

    def test_token_store_never_plaintext(self):
        class FakeProtector:
            def protect(self, data):
                return b"ENC:" + data[::-1]
            def unprotect(self, data):
                return data[4:][::-1]
        with tempfile.TemporaryDirectory() as tmp:
            store = TokenStore(Path(tmp), protector=FakeProtector())
            token = "123456789:" + "A" * 35
            store.save(token)
            self.assertNotIn(token.encode(), store.path.read_bytes())
            self.assertEqual(store.load(), token)
            with self.assertRaises(MuseTGError):
                store.save("not-a-token")

    def test_telegram_error_never_leaks_token(self):
        token = "123456789:" + "B" * 35
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url, 401, "Unauthorized", {},
                io.BytesIO(b'{"ok":false,"description":"Unauthorized"}'))
        client = TelegramClient(token, opener=opener)
        with self.assertRaises(MuseTGError) as ctx:
            client.get_me()
        self.assertNotIn(token, str(ctx.exception))


class SeniorFixTest(unittest.TestCase):
    def test_stale_button_does_not_consume_current_pending(self):
        h = Harness()
        h.msg("first")
        old = h.pending_buttons()[1][1]  # deny button
        h.deny()
        h.msg("second")
        current = h.pending_buttons()[0][1]
        h.tap(old)  # stale button from chat history
        h.tap(current)
        self.assertEqual(h.bridge.sent, [("chris-pc", "second")])

    def test_non_ascii_callback_data_no_crash(self):
        h = Harness()
        h.msg("y")
        h.tap("a:\u00e9\u00e9")
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])

    def test_tab_bidi_trailing_continuation_refused(self):
        h = Harness()
        for text in ["git che\t", "a\u202eb", "echo hi\\", "echo `"]:
            h.msg(text)
            self.assertIn("Refusing", h.telegram.last_text, repr(text))
        self.assertEqual(h.bridge.sent, [])

    def test_bad_pairing_code_silence(self):
        h = Harness(paired=False, paused=True)
        state = h.state()
        state.pairing_hash = _sha256("right-code")
        state.pairing_expires = NOW + 600
        h.store.save(state)
        h.msg("/start wrong-code")
        self.assertEqual(h.telegram.messages, [])

    def test_telegram_unpair_clears_pairing_hash(self):
        h = Harness()
        state = h.state()
        state.pairing_hash = _sha256("leftover")
        state.pairing_expires = NOW + 600
        h.store.save(state)
        h.msg("/unpair yes")
        self.assertIsNone(h.state().pairing_hash)
        h.msg("/start leftover", user=STRANGER, chat=333)
        self.assertFalse(h.state().paired)

    def test_pause_persists_when_audit_fails(self):
        h = Harness()
        def boom(*a, **k):
            raise MuseTGError("disk full")
        h.audit.record = boom
        h.msg("/pause")
        self.assertTrue(h.state().paused)

    def test_send_escape_types_agent_slash_command(self):
        h = Harness()
        h.msg("/send /compact")
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "/compact")])

    def test_stale_state_save_refused(self):
        h = Harness()
        stale = h.state()
        fresh = h.state()
        fresh.paused = True
        fresh.bump()
        h.store.save(fresh)
        stale.paused = False
        stale.bump()
        with self.assertRaises(MuseTGError):
            h.store.save(stale)
        self.assertTrue(h.state().paused)

    def test_singleton_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = FileLock(Path(tmp) / "daemon.lock").acquire()
            try:
                with self.assertRaises(MuseTGError):
                    FileLock(Path(tmp) / "daemon.lock").acquire()
            finally:
                lock.release()

    def test_capture_utf16_cap_and_cf_strip(self):
        screen = "\U0001F600" * 4000 + "a\u202eb"
        cleaned = sanitize_pane(screen)
        self.assertLessEqual(_utf16_units(cleaned), 3100)
        self.assertNotIn("\u202e", cleaned)
        self.assertLessEqual(_utf16_units(_truncate_utf16(screen, 4096)), 4096)


class UIIntegrationTest(unittest.TestCase):
    def test_approve_edits_card_to_terminal(self):
        h = Harness()
        h.msg("echo hi")
        card_id = h.telegram.cards[-1][2]
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "echo hi")])
        self.assertEqual(h.telegram.edits[-1][1], card_id)
        self.assertIn("Approved", h.telegram.edits[-1][2].text)
        self.assertEqual(h.telegram.edits[-1][2].buttons, [])

    def test_deny_edits_card_no_extra_message(self):
        h = Harness()
        h.msg("echo hi")
        count = len(h.telegram.messages)
        h.deny()
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("Denied", h.telegram.edits[-1][2].text)
        self.assertEqual(len(h.telegram.messages), count)

    def test_edit_supersedes_then_replacement_types(self):
        h = Harness()
        h.msg("echo old")
        edit_data = h.pending_buttons()[2][1]
        h.tap(edit_data)
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("Superseded", h.telegram.edits[-1][2].text)
        h.msg("echo new")
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "echo new")])

    def test_rex_bridge_capture_uses_server_side_tail_40(self):
        calls = []

        class StubClient:
            def capture(self, pane, tail=None):
                calls.append((pane, tail))
                return "screen"

        bridge = RexBridge.__new__(RexBridge)
        bridge._client = StubClient()
        self.assertEqual(bridge.capture("chris-pc"), "screen")
        self.assertEqual(calls, [("chris-pc", 40)])

    def test_capture_result_card_raw_toggle(self):
        h = Harness()
        h.bridge.screen = "line1\nline2 done\n"
        h.msg("/capture")
        self.assertIn("Capture", h.telegram.last_text)
        self.assertNotIn("<pre>", h.telegram.last_text)
        raw_data = h.pending_buttons()[0][1]
        h.tap(raw_data)
        self.assertIn("<pre>", h.telegram.edits[-1][2].text)
        self.assertIn("screen, not scrollback",
                      h.telegram.edits[-1][2].text)
        h.tap(raw_data)
        self.assertNotIn("<pre>", h.telegram.edits[-1][2].text)

    def test_unknown_result_nonce_toast_no_action(self):
        h = Harness()
        h.tap("r:nope")
        self.assertIn("Expired", h.telegram.callbacks[-1][1])
        self.assertEqual(h.telegram.edits, [])

    def test_status_buttons_pause_resume_tail(self):
        h = Harness()
        h.msg("/status")  # creates + pins status card
        self.assertEqual(len(h.telegram.pins), 1)
        h.tap("ui:pause:1")
        self.assertTrue(h.state().paused)
        h.tap("ui:resume:2")  # pause bumped generation; card re-rendered
        self.assertFalse(h.state().paused)
        h.tap("ui:tail:3")
        self.assertIn("Capture", h.telegram.last_text)

    def test_stale_status_buttons_do_not_act(self):
        # F2: card rendered at generation 1; a later local pause bumps
        # generation, so its Resume/Tail taps must not undo the pause
        # or disclose a capture. Unbound legacy data is stale too.
        h = Harness()
        h.msg("/status")
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        messages = len(h.telegram.messages)
        h.tap("ui:resume:1")
        self.assertTrue(h.state().paused)
        self.assertIn("Stale", h.telegram.callbacks[-1][1])
        h.tap("ui:tail:1")
        h.tap("ui:resume")
        self.assertTrue(h.state().paused)
        self.assertNotIn("Capture", h.telegram.last_text)
        self.assertEqual(len(h.telegram.messages), messages)

    def test_stranger_ui_callback_silence(self):
        h = Harness()
        h.msg("/status")
        h.tap("ui:pause:1", user=STRANGER, chat=333)
        self.assertFalse(h.state().paused)

    def test_old_state_without_status_id_loads(self):
        h = Harness()
        raw = json.loads((h.home / "state.json").read_text())
        raw.pop("status_message_id", None)
        (h.home / "state.json").write_text(json.dumps(raw))
        self.assertIsNone(h.store.load().status_message_id)

    def test_verdict_red_on_destructive_card(self):
        h = Harness()
        h.msg("git push origin main")
        self.assertIn("🔴", h.telegram.last_text)
        h.deny()  # verdict display-only; deny still works
        self.assertEqual(h.bridge.sent, [])


if __name__ == "__main__":
    unittest.main()

class AutoReplyTest(unittest.TestCase):
    def _approve(self, h, baseline="PS C:\\scratch> "):
        h.bridge.screen = baseline
        h.msg("opencode.cmd run review")
        h.approve()
        return h

    def test_done_pushes_once_after_stable_prompt(self):
        h = self._approve(Harness())
        h.bridge.screen = "review done\nPS C:\\scratch> "
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        h.daemon._poll_auto_reply()
        self.assertNotIn("Done", h.telegram.last_text)
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        count = len(h.telegram.messages)
        h.clock[0] += 60; h.daemon._poll_auto_reply()
        self.assertEqual(len(h.telegram.messages), count)

    def test_waiting_and_error(self):
        for screen, word in [("Fix? [y/n]\n", "Waiting"),
                             ("Traceback (most recent call last):\nValueError: x\n", "Error")]:
            h = self._approve(Harness())
            h.bridge.screen = screen
            for _ in range(2):
                h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
                h.daemon._poll_auto_reply()
            self.assertIn(word, h.telegram.last_text)

    def test_unchanged_baseline_never_fires_then_timeout(self):
        h = self._approve(Harness(), baseline="Fix? [y/n]\n")
        for _ in range(3):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertNotIn("Waiting", h.telegram.last_text)
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS
        h.daemon._poll_auto_reply()
        self.assertIn("Still working", h.telegram.last_text)

    def test_pause_and_new_text_cancel(self):
        h = self._approve(Harness())
        h.msg("/pause")
        h.bridge.screen = "done\nPS C:\\scratch> "
        h.clock[0] += 999; h.daemon._poll_auto_reply()
        self.assertNotIn("Done", h.telegram.last_text)
        h2 = self._approve(Harness())
        h2.msg("another")
        h2.bridge.screen = "done\nPS C:\\scratch> "
        h2.clock[0] += 999; h2.daemon._poll_auto_reply()
        self.assertNotIn("Done", h2.telegram.last_text)

    def test_audit_failure_suppresses_result_card(self):
        # F3: auto-reply disclosure is audit fail-closed like /capture.
        h = self._approve(Harness())
        def boom(*args, **kwargs):
            raise MuseTGError("audit not writable")
        h.daemon.audit.record = boom
        h.bridge.screen = "review done\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertNotIn("Done", h.telegram.last_text)
        self.assertIsNone(h.daemon._auto_reply)
        self.assertIsNone(h.daemon._auto_reply_resume)

    def test_keep_waiting_resumes_after_timeout(self):
        h = self._approve(Harness())
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS + 1
        h.daemon._poll_auto_reply()
        self.assertIn("Still working", h.telegram.last_text)
        h.tap(h.pending_buttons()[0][1])  # Keep waiting
        h.bridge.screen = "done\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)


class WaitingAnswerTest(unittest.TestCase):
    def _waiting(self, screen="Overwrite file? [y/n]\n"):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run it")
        h.approve()
        h.bridge.sent.clear()
        h.bridge.screen = screen
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Waiting", h.telegram.last_text)
        return h

    def _ans_buttons(self, h):
        card = h.telegram.cards[-1][1]
        return [b for row in card.buttons for b in row
                if b[1].startswith("ans:")]

    def test_yn_tap_types_exactly_once_and_rewatches(self):
        h = self._waiting()
        buttons = self._ans_buttons(h)
        self.assertEqual([b[0] for b in buttons],
                         ["✅ Yes (y)", "🚫 No (n)"])
        h.tap(buttons[0][1])
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])
        h.tap(buttons[0][1])  # double-tap / replay
        h.tap(buttons[1][1])
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])
        self.assertIn("Answered: ✅ Yes (y)",
                      h.telegram.edits[-1][2].text)
        # Watch restarted: next done pushes without /capture.
        h.bridge.screen = "overwritten\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)

    def test_menu_tap_types_digit(self):
        h = self._waiting("Choose an action:\n❯ 1. Fix\n  2. Revert\n")
        buttons = self._ans_buttons(h)
        self.assertEqual(len(buttons), 2)
        h.tap(buttons[1][1])
        self.assertEqual(h.bridge.sent, [("chris-pc", "2")])

    def test_stale_screen_recheck_types_nothing(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        h.bridge.screen = "Something else entirely? [y/n]\n"
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("stale", h.telegram.callbacks[-1][1].lower())

    def test_expired_answer_types_nothing(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        h.clock[0] += muse_tg.APPROVAL_TTL_SECONDS + 1
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])

    def test_pause_and_kill_cancel(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        h.msg("/pause")
        h.msg("/resume")
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])
        h2 = self._waiting()
        data2 = self._ans_buttons(h2)[0][1]
        self.assertFalse(h2.msg("/kill"))
        h2.tap(data2)
        self.assertEqual(h2.bridge.sent, [])

    def test_stranger_tap_does_not_consume(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        h.tap(data, user=STRANGER, chat=333)
        self.assertEqual(h.bridge.sent, [])
        h.tap(data)
        self.assertEqual(h.bridge.sent, [("chris-pc", "y")])

    def test_new_text_supersedes_waiting_buttons(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        h.msg("manual answer")
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])
        h.approve()
        self.assertEqual(h.bridge.sent, [("chris-pc", "manual answer")])

    def test_local_pane_change_invalidates(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        state = h.state()
        state.pane = "other-pane"
        state.bump()
        h.store.save(state)
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])

    def test_capture_failure_recheck_types_nothing(self):
        h = self._waiting()
        data = self._ans_buttons(h)[0][1]
        def boom(pane):
            raise RuntimeError("bridge down")
        h.bridge.capture = boom
        h.tap(data)
        self.assertEqual(h.bridge.sent, [])


class ShellForegroundGuardTest(unittest.TestCase):
    def test_prose_to_shell_blocked_then_override_sends(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("Review the packet and grade it")
        self.assertIn("Foreground: PowerShell", h.telegram.last_text)
        self.assertIn("send to PowerShell",
                      h.pending_buttons()[0][0])
        h.approve()
        self.assertEqual(h.bridge.sent, [])  # nothing typed yet
        self.assertIn("Nothing typed yet", h.telegram.last_text)
        override = h.pending_buttons()[0][1]
        self.assertTrue(override.startswith("o:"))
        h.tap(override)
        self.assertEqual(
            h.bridge.sent,
            [("chris-pc", "Review the packet and grade it")])
        h.tap(override)  # single-use
        self.assertEqual(len(h.bridge.sent), 1)

    def test_deny_on_override_warning_types_nothing(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("Review the packet")
        h.approve()
        h.tap(h.pending_buttons()[1][1])  # Deny on warning
        self.assertEqual(h.bridge.sent, [])
        self.assertIsNone(h.daemon.pending)

    def test_override_without_warning_never_sends(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        forged = "o:" + h.pending_buttons()[0][1].split(":", 1)[1]
        h.tap(forged)
        self.assertEqual(h.bridge.sent, [])
        h.approve()  # pending not consumed by forged override
        self.assertEqual(len(h.bridge.sent), 1)

    def test_shell_command_one_tap_when_card_named_shell(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run \"grade it\"")
        h.approve()
        self.assertEqual(len(h.bridge.sent), 1)

    def test_agent_prose_one_tap(self):
        h = Harness()  # MockBridge screen ends in agent [y/n]
        h.msg("Review the packet and grade it")
        self.assertIn("Foreground: agent UI", h.telegram.last_text)
        h.approve()
        self.assertEqual(len(h.bridge.sent), 1)

    def test_foreground_change_to_shell_blocked(self):
        h = Harness()
        h.msg("Review the packet")  # agent foreground at preview
        h.bridge.screen = "PS C:\\scratch> "  # agent exited meanwhile
        h.approve()
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("Nothing typed yet", h.telegram.last_text)

    def test_unknown_foreground_override_and_rewarn_on_change(self):
        h = Harness()
        h.bridge.screen = "some output\nmore output"
        h.msg("Review the packet")
        self.assertIn("Foreground: unknown", h.telegram.last_text)
        h.approve()
        self.assertEqual(h.bridge.sent, [])
        override = h.pending_buttons()[0][1]
        h.bridge.screen = "PS C:\\scratch> "  # changed since warning
        h.tap(override)
        self.assertEqual(h.bridge.sent, [])  # re-warned, not sent
        self.assertIn("PowerShell", h.telegram.last_text)
        h.tap(h.pending_buttons()[0][1])  # override matching warning
        self.assertEqual(len(h.bridge.sent), 1)

    def test_capture_failure_fails_closed_to_override(self):
        h = Harness()
        def boom(pane):
            raise RuntimeError("bridge down")
        h.bridge.capture = boom
        h.msg("Review the packet")
        h.approve()
        self.assertEqual(h.bridge.sent, [])
        h.tap(h.pending_buttons()[0][1])
        self.assertEqual(len(h.bridge.sent), 1)


class RestartWatchTest(unittest.TestCase):
    def _watching(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        self.assertIsNotNone(h.daemon._auto_reply)
        return h

    def _restart(self, h):
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        return daemon

    def test_watch_persisted_hash_only_and_resumed(self):
        h = self._watching()
        raw = (h.home / "watch.json").read_text()
        self.assertNotIn("run review", raw)  # no message/pane text
        daemon = self._restart(h)
        daemon.startup_reconcile()
        self.assertIn("watch resumed", h.telegram.last_text)
        self.assertIn("dropped", h.telegram.last_text)
        self.assertIsNotNone(daemon._auto_reply)
        h.bridge.screen = "Grade: B+ fix-first\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        self.assertIn("truncated", h.telegram.last_text)
        self.assertFalse((h.home / "watch.json").exists())

    def test_watch_lost_on_generation_change_reported(self):
        h = self._watching()
        state = h.state()
        state.paused = True
        state.bump()  # local pause while relay down
        h.store.save(state)
        daemon = self._restart(h)
        daemon.startup_reconcile()
        self.assertIn("watch was lost", h.telegram.last_text)
        self.assertIsNone(daemon._auto_reply)
        self.assertFalse((h.home / "watch.json").exists())

    def test_corrupt_watch_dropped_and_reported(self):
        h = Harness()
        (h.home / "watch.json").write_text("{garbage")
        h.daemon.startup_reconcile()
        self.assertIn("corrupt", h.telegram.last_text)
        self.assertFalse((h.home / "watch.json").exists())

    def test_startup_notice_throttled(self):
        h = Harness()
        h.daemon.startup_reconcile()
        self.assertIn("Relay restarted", h.telegram.last_text)
        count = len(h.telegram.messages)
        h.daemon.startup_reconcile()
        self.assertEqual(len(h.telegram.messages), count)
        h.clock[0] += muse_tg.STARTUP_NOTICE_MIN_INTERVAL + 1
        h.daemon.startup_reconcile()
        self.assertEqual(len(h.telegram.messages), count + 1)

    def test_drop_pending_retries_transient_failure(self):
        h = Harness()
        calls = []
        def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise MuseTGError("Telegram deleteWebhook unreachable")
        h.telegram.delete_webhook_drop_pending = flaky
        sleeps = []
        h.daemon.sleeper = sleeps.append
        h.daemon._drop_pending_with_retry()
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(sleeps), 2)

    def test_drop_pending_409_fatal(self):
        h = Harness()
        def conflict():
            raise muse_tg.TelegramError("Conflict", code=409)
        h.telegram.delete_webhook_drop_pending = conflict
        with self.assertRaises(MuseTGError):
            h.daemon._drop_pending_with_retry()

    def test_old_state_without_startup_notice_field_loads(self):
        h = Harness()
        raw = json.loads((h.home / "state.json").read_text())
        raw.pop("last_startup_notice_at", None)
        (h.home / "state.json").write_text(json.dumps(raw))
        self.assertEqual(h.store.load().last_startup_notice_at, 0.0)


class StatusDetailTest(unittest.TestCase):
    def test_status_shows_thinking_foreground_then_last_result(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.clock[0] += 30
        h.msg("/status")
        self.assertIn("Agent: thinking", h.telegram.last_text)
        self.assertIn("Watch: watching", h.telegram.last_text)
        self.assertIn("Foreground: PowerShell", h.telegram.last_text)
        h.bridge.screen = "done\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        h.clock[0] += 30
        h.msg("/status")
        self.assertIn("last result done", h.telegram.last_text)
        self.assertIn("Watch: none", h.telegram.last_text)


class CaptureTruncationTest(unittest.TestCase):
    def test_full_screen_capture_labelled_last_screen_only(self):
        h = Harness()
        h.bridge.screen = "\n".join(
            f"finding line {i} " + "x" * 80 for i in range(40))
        h.msg("/capture")
        self.assertIn("Last screen only", h.telegram.last_text)
        h.tap(h.pending_buttons()[0][1])
        self.assertIn("earlier output truncated",
                      h.telegram.edits[-1][2].text)

    def test_short_capture_still_labelled_screen_only(self):
        # Capture is always screen-not-scrollback; a short screen
        # can still have scrolled earlier output off.
        h = Harness()
        h.bridge.screen = "line1\nline2 done\n"
        h.msg("/capture")
        self.assertIn("Last screen only", h.telegram.last_text)

    def test_auto_reply_transcript_recovers_scrolled_lines(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.bridge.screen = "\n".join(
            [f"finding line {i} review" for i in range(1, 21)]
            + ["working"])
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        h.daemon._poll_auto_reply()
        h.bridge.screen = "\n".join(
            [f"finding line {i} review" for i in range(15, 36)]
            + ["Grade: B+ fix-first", "PS C:\\scratch> "])
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        self.assertNotIn("scrolled between captures",
                         h.telegram.last_text)
        card = h.telegram.cards[-1][1]
        h.tap([b for row in card.buttons for b in row
               if b[1].startswith("r:")][0][1])
        raw = h.telegram.edits[-1][2].text
        self.assertIn("finding line 2 review", raw)
        self.assertIn("finding line 35 review", raw)
        self.assertIn("stitched captures", raw)


class RawPagingCallbackTest(unittest.TestCase):
    def test_transcript_raw_pages_via_buttons(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.bridge.screen = "\n".join(
            [f"finding line {i} " + "x" * 90 for i in range(1, 31)]
            + ["working"])
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        h.daemon._poll_auto_reply()
        h.bridge.screen = "\n".join(
            [f"finding line {i} " + "x" * 90 for i in range(25, 56)]
            + ["PS C:\\scratch> "])
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        card = h.telegram.cards[-1][1]
        h.tap([b for row in card.buttons for b in row
               if b[1].startswith("r:")][0][1])
        self.assertIn("page 1/", h.telegram.edits[-1][2].text)
        buttons = [b for row in h.telegram.edits[-1][2].buttons
                   for b in row]
        h.tap([d for label, d in buttons
               if label.startswith("Next")][0])
        self.assertIn("page 2/", h.telegram.edits[-1][2].text)
        buttons = [b for row in h.telegram.edits[-1][2].buttons
                   for b in row]
        h.tap([d for label, d in buttons
               if label.startswith("⬅")][0])
        self.assertIn("page 1/", h.telegram.edits[-1][2].text)


class ReviewFixDaemonTest(unittest.TestCase):
    def test_escape_heavy_text_refused_exact_preview(self):
        h = Harness()
        h.msg("&" * 1000)
        self.assertIn("HTML-special", h.telegram.last_text)
        self.assertEqual(h.bridge.sent, [])

    def test_partial_shell_command_blocks_prose(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> opencode"
        h.msg("Review the packet")
        h.approve()
        self.assertEqual(h.bridge.sent, [])
        self.assertIn("Nothing typed yet", h.telegram.last_text)

    def test_timeout_watch_restart_fresh_keep_waiting_card(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS + 1
        h.daemon._poll_auto_reply()
        self.assertIn("Still working", h.telegram.last_text)
        # Restart: old card button is dead, fresh card must resume.
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        daemon.startup_reconcile()
        self.assertIn("fresh Keep waiting", h.telegram.messages[-2][1])
        card = h.telegram.cards[-1][1]
        self.assertIn("Still working", card.text)
        keep = [b for row in card.buttons for b in row
                if b[1].startswith("w:")][0]
        h.tap(keep[1])
        self.assertIsNotNone(daemon._auto_reply)
        h.bridge.screen = "Grade: A ship it\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)

    def test_lost_watch_reported_despite_notice_throttle(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.daemon.startup_reconcile()  # sets throttle timestamp
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        daemon.startup_reconcile()  # same clock: inside throttle
        self.assertIn("watch was lost", h.telegram.last_text)

    def test_finished_while_down_is_done_not_still_working(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        daemon.startup_reconcile()
        h.bridge.screen = "Grade: B+ fix-first\nPS C:\\scratch> "
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS + 60
        daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        self.assertNotIn("Still working", h.telegram.last_text)

    def test_baseline_verdict_not_in_new_summary(self):
        h = Harness()
        h.bridge.screen = "Grade: A old result\nPS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.bridge.screen = "new finding only here\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        self.assertNotIn("old result", h.telegram.last_text)

    def test_raw_reveal_bound_to_generation_and_pause(self):
        h = Harness()
        h.bridge.screen = "line1\nline2\n"
        h.msg("/capture")
        raw = h.pending_buttons()[0][1]
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        edits = len(h.telegram.edits)
        h.tap(raw)
        self.assertEqual(len(h.telegram.edits), edits)
        self.assertIn("Stale", h.telegram.callbacks[-1][1])

    def test_forged_keep_waiting_on_done_card_no_resume(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS + 1
        h.daemon._poll_auto_reply()  # timeout, resume armed
        h.msg("/capture", date=h.clock[0])
        capture_buttons = [b for row in h.telegram.cards[-1][1].buttons
                           for b in row]
        capture_nonce = capture_buttons[0][1].split(":", 1)[1]
        h.tap(f"w:{capture_nonce}")
        self.assertIsNone(h.daemon._auto_reply)
        self.assertIn("No watch", h.telegram.callbacks[-1][1])
