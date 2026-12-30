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
                     PendingWaitingAnswer, RexBridge, State, StateStore,
                     TelegramClient, TokenStore, _sha256,
                     _truncate_utf16, _utf16_units, activity_line,
                     format_duration, sanitize_pane)

OWNER, CHAT, STRANGER = 111, 222, 999
NOW = 1_800_000_000.0


class FakeTelegram:
    def __init__(self):
        self.messages = []      # (chat_id, text, buttons)
        self.callbacks = []     # (callback_id, text)
        self.cards = []         # (chat_id, card, message_id)
        self.edits = []         # (chat_id, message_id, card)
        self.pins = []
        self.pending_updates = []   # queued while the daemon was down
        self.get_updates_calls = []  # (offset, timeout)
        self.drop_pending_calls = 0
        self._next_message_id = 1000

    def get_updates(self, offset, timeout=30):
        self.get_updates_calls.append((offset, timeout))
        return list(self.pending_updates)

    def delete_webhook_drop_pending(self):
        self.drop_pending_calls += 1
        self.pending_updates = []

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

    def make_msg(self, text, user=OWNER, chat=CHAT, chat_type="private",
                 date=None, **extra):
        message = {"message_id": self.next_id, "date": NOW if date is None else date,
                   "chat": {"id": chat, "type": chat_type},
                   "from": {"id": user, "is_bot": False}, "text": text}
        message.update(extra)
        update = {"update_id": self.next_id, "message": message}
        self.next_id += 1
        return update

    def msg(self, text, user=OWNER, chat=CHAT, chat_type="private",
            date=None, **extra):
        return self.daemon.handle_update(
            self.make_msg(text, user=user, chat=chat,
                          chat_type=chat_type, date=date, **extra))

    def make_tap(self, data, user=OWNER, chat=CHAT):
        update = {"update_id": self.next_id, "callback_query": {
            "id": f"cb{self.next_id}", "from": {"id": user, "is_bot": False},
            "data": data,
            "message": {"message_id": 1, "date": NOW,
                        "chat": {"id": chat, "type": "private"},
                        "from": {"id": 555, "is_bot": True}}}}
        self.next_id += 1
        return update

    def tap(self, data, user=OWNER, chat=CHAT):
        return self.daemon.handle_update(
            self.make_tap(data, user=user, chat=chat))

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

    def test_token_store_blob_bytes_exact_including_lf(self):
        # Windows text-mode os.open translates LF to CRLF and corrupts
        # a DPAPI blob containing 0x0A bytes (dogfood 2026-12-29).
        # The stored file must be byte-identical to the blob.
        class LfProtector:
            def protect(self, data):
                return b"\n\r\nENC\n" + data[::-1] + b"\n"
            def unprotect(self, data):
                return data[7:-1][::-1]
        with tempfile.TemporaryDirectory() as tmp:
            store = TokenStore(Path(tmp), protector=LfProtector())
            token = "123456789:" + "A" * 35
            store.save(token)
            self.assertEqual(
                store.path.read_bytes(),
                b"\n\r\nENC\n" + token.encode()[::-1] + b"\n")
            self.assertEqual(store.load(), token)

    def test_token_store_verify_failure_stores_nothing(self):
        # Dogfood 2026-12-29: login stored a DPAPI blob no decrypt
        # could open, and the failure only surfaced at doctor. Save
        # must verify the roundtrip and refuse to store a bad blob.
        class CorruptProtector:
            def protect(self, data):
                return b"ENC:garbage"
            def unprotect(self, data):
                return b"wrong"
        class RaisingProtector:
            def protect(self, data):
                return b"ENC:garbage"
            def unprotect(self, data):
                raise MuseTGError("CryptUnprotectData failed")
        token = "123456789:" + "A" * 35
        for protector in (CorruptProtector(), RaisingProtector()):
            with tempfile.TemporaryDirectory() as tmp:
                store = TokenStore(Path(tmp), protector=protector)
                with self.assertRaises(MuseTGError):
                    store.save(token)
                self.assertFalse(store.path.exists())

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

    # -- speed slice: 5s poll + fast Done on the idle pair -------

    _PAIR = ("Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
             "~/dev/opencode-scratch  84.8K (42%) · 99.8% cache"
             "  ctrl+p commands")
    _BUSY = ("Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
             "esc interrupt  85.2K (43%) · 99.6% cache"
             "  ctrl+p commands\n"
             "~/dev/opencode-scratch  116.1K (58%) · 89% cache"
             "  ctrl+p commands")

    def _approve_idle(self, h):
        h.bridge.screen = "previous answer\n" + self._PAIR
        h.msg("what is the weather")
        h.approve()
        self.assertIsNotNone(h.daemon._auto_reply)
        return h

    def _poll(self, h, screen):
        h.bridge.screen = screen
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        h.daemon._poll_auto_reply()

    def test_fast_done_fires_first_idle_poll(self):
        h = self._approve_idle(Harness())
        self._poll(h, "thinking\n" + self._BUSY)
        self.assertNotIn("Done", h.telegram.last_text)
        # Finish caught on the next poll: pair + changed + age
        # gate met fires at stable=1, no second identical screen.
        self._poll(h, "sunny tomorrow\n" + self._PAIR)
        self.assertIn("Done", h.telegram.last_text)
        self.assertIsNone(h.daemon._auto_reply)

    def test_fast_done_unchanged_pair_never_fires(self):
        h = self._approve_idle(Harness())
        for _ in range(4):  # pair present, identical to baseline
            self._poll(h, "previous answer\n" + self._PAIR)
        self.assertNotIn("Done", h.telegram.last_text)
        self.assertIsNotNone(h.daemon._auto_reply)

    def test_fast_done_send_race_age_gate(self):
        # Prompt echo changes the screen while the idle pair is
        # still adjacent, before the agent reacts: first poll
        # must not fire. A genuinely fast answer on the same
        # screen still fires via two-stable on the next poll.
        h = self._approve_idle(Harness())
        echo = "previous answer\nwhat is the weather\n" + self._PAIR
        self._poll(h, echo)
        self.assertNotIn("Done", h.telegram.last_text)
        self._poll(h, echo)
        self.assertIn("Done", h.telegram.last_text)

    def test_fast_done_busy_marker_vetoes(self):
        h = self._approve_idle(Harness())
        self._poll(h, "thinking\n" + self._BUSY)
        # Pair adjacent but a busy marker is in the tail: no
        # fast fire (and classify_pane reads working).
        self._poll(h, "esc interrupt\nsunny\n" + self._PAIR)
        self.assertNotIn("Done", h.telegram.last_text)
        self._poll(h, "sunny tomorrow\n" + self._PAIR)
        self.assertIn("Done", h.telegram.last_text)

    def test_non_pair_done_still_needs_two_stable(self):
        # Shell-prompt return and single-phrase idle keep the
        # two-stable rule even well past the fast-path age gate.
        for screen in ["review done\nPS C:\\scratch> ",
                       "sunny tomorrow\nctrl+p commands"]:
            h = self._approve(Harness())
            h.bridge.screen = screen
            h.clock[0] += 30
            h.daemon._poll_auto_reply()
            self.assertNotIn("Done", h.telegram.last_text, screen)
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
            self.assertIn("Done", h.telegram.last_text, screen)

    def test_fast_done_not_on_resumed_first_observation(self):
        # First screen after a restart/Keep-waiting resume may
        # predate the downtime: it keeps the stability rule.
        # The next identical poll fires as before.
        h = self._approve_idle(Harness())
        self._poll(h, "thinking\n" + self._BUSY)
        watch = h.daemon._auto_reply
        watch.first_observation_pending = True
        watch.stable, watch.last_hash = 0, ""
        self._poll(h, "sunny tomorrow\n" + self._PAIR)
        self.assertNotIn("Done", h.telegram.last_text)
        self._poll(h, "sunny tomorrow\n" + self._PAIR)
        self.assertIn("Done", h.telegram.last_text)
        # Rebaseline (baseline capture failed at send): first
        # pair screen is adopted as baseline, never fired on.
        h2 = self._approve_idle(Harness())
        h2.daemon._auto_reply.needs_rebaseline = True
        self._poll(h2, "sunny tomorrow\n" + self._PAIR)
        self.assertNotIn("Done", h2.telegram.last_text)
        self.assertIsNotNone(h2.daemon._auto_reply)

    def test_poll_interval_and_slow_capture_scheduling(self):
        self.assertEqual(muse_tg.AUTO_REPLY_POLL_SECONDS, 5.0)
        h = self._approve(Harness())
        captures = []
        def slow_capture(pane):
            captures.append(pane)
            h.clock[0] += 7  # capture overruns the 5s interval
            return "working\ncompiling"
        h.bridge.capture = slow_capture
        h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
        poll_start = h.clock[0]
        h.daemon._poll_auto_reply()
        watch = h.daemon._auto_reply
        # Next poll is 1s after capture end, not already overdue:
        # an immediate second call captures nothing (no busy-loop,
        # no backlog), and the long-poll wakes at the due time.
        self.assertEqual(watch.next_poll, poll_start + 7 + 1)
        h.daemon._poll_auto_reply()
        self.assertEqual(len(captures), 1)
        self.assertEqual(h.daemon._effective_poll_timeout(30), 1)
        h.clock[0] += 1
        h.daemon._poll_auto_reply()
        self.assertEqual(len(captures), 2)
        # Idle daemon keeps the caller's long-poll.
        h.daemon._auto_reply = None
        self.assertEqual(h.daemon._effective_poll_timeout(30), 30)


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
        before = len(h.telegram.messages)
        daemon.startup_reconcile()
        # Resumed watch is silent: no restart ping, result follows.
        self.assertFalse(any("Relay restarted" in m[1]
                             for m in h.telegram.messages[before:]))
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

    def test_plain_restart_never_pings(self):
        h = Harness()
        for advance in (0, 600, 6 * 3600, 7 * 24 * 3600):
            h.clock[0] += advance
            h.daemon.startup_reconcile()
            self.assertFalse(any("Relay restarted" in m[1]
                                 for m in h.telegram.messages))

    def test_lost_watch_notice_still_pings(self):
        h = self._watching()
        h.daemon.startup_reconcile()  # resumed silently
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        daemon = self._restart(h)
        daemon.startup_reconcile()
        self.assertIn("watch was lost", h.telegram.last_text)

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


class DroppedMessagePingTest(unittest.TestCase):
    """Restart pings only when the owner's own queued updates were
    dropped unexecuted; empty/stranger queues stay silent."""

    def _startup(self, h):
        h.daemon._drop_pending_with_retry()
        h.daemon.startup_reconcile()
        return [m for m in h.telegram.messages if "dropped" in m[1]]

    def test_owner_message_pending_pings_once_with_count(self):
        h = Harness()
        h.telegram.pending_updates = [h.make_msg("SECRET-TEXT")]
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertEqual(pings[0][0], CHAT)
        self.assertIn("dropped 1 message you sent while it was down",
                      pings[0][1])
        self.assertNotIn("SECRET-TEXT", pings[0][1])
        # Peek acked nothing: offset 0, no long-poll; queue dropped.
        self.assertEqual(h.telegram.get_updates_calls, [(0, 0)])
        self.assertEqual(h.telegram.pending_updates, [])
        self.assertEqual(h.telegram.drop_pending_calls, 1)
        audit_raw = (h.home / "audit.jsonl").read_text()
        self.assertIn('"startup_dropped_updates"', audit_raw)
        self.assertIn('"count": 1', audit_raw)
        self.assertNotIn("SECRET-TEXT", audit_raw)
        # Reconcile again: the same loss never re-pings.
        h.daemon.startup_reconcile()
        self.assertEqual(
            len([m for m in h.telegram.messages if "dropped" in m[1]]), 1)

    def test_multiple_owner_messages_and_tap_counted(self):
        h = Harness()
        h.telegram.pending_updates = [
            h.make_msg("one"), h.make_msg("two"), h.make_msg("three"),
            h.make_tap("a:nonce"),
            h.make_msg("stranger", user=STRANGER, chat=333),
            h.make_tap("a:nonce", user=STRANGER, chat=333),
            h.make_msg("group", chat=-100, chat_type="group"),
            h.make_msg("forwarded", forward_origin={"type": "user"}),
        ]
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertIn("dropped 3 messages and 1 tap you sent", pings[0][1])

    def test_owner_tap_only_pings(self):
        h = Harness()
        h.telegram.pending_updates = [h.make_tap("a:nonce")]
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertIn("dropped 1 tap you sent", pings[0][1])

    def test_stranger_only_pending_silent(self):
        h = Harness()
        h.telegram.pending_updates = [
            h.make_msg("hi", user=STRANGER, chat=333),
            h.make_tap("a:nonce", user=STRANGER, chat=333),
        ]
        self.assertEqual(self._startup(h), [])
        self.assertEqual(h.telegram.pending_updates, [])

    def test_empty_queue_silent(self):
        h = Harness()
        self.assertEqual(self._startup(h), [])
        self.assertFalse(any("Relay restarted" in m[1]
                             for m in h.telegram.messages))

    def test_unpaired_pending_silent_and_not_peeked(self):
        h = Harness(paired=False, paused=True)
        h.telegram.pending_updates = [h.make_msg("hello")]
        self.assertEqual(self._startup(h), [])
        self.assertEqual(h.telegram.get_updates_calls, [])
        self.assertEqual(h.telegram.pending_updates, [])

    def test_peek_failure_still_drops_and_stays_silent(self):
        h = Harness()
        h.telegram.pending_updates = [h.make_msg("hello")]
        def boom(offset, timeout=30):
            raise MuseTGError("Telegram getUpdates unreachable")
        h.telegram.get_updates = boom
        self.assertEqual(self._startup(h), [])
        self.assertEqual(h.telegram.drop_pending_calls, 1)
        self.assertEqual(h.telegram.pending_updates, [])

    def test_peek_cap_words_count_as_lower_bound(self):
        h = Harness()
        h.telegram.pending_updates = (
            [h.make_msg("one"), h.make_msg("two")]
            + [h.make_msg("spam", user=STRANGER, chat=333)
               for _ in range(98)])
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertIn("dropped at least 2 messages", pings[0][1])

    def test_queued_updates_never_executed(self):
        h = Harness()
        h.telegram.pending_updates = [
            h.make_msg("rm -rf /"), h.make_tap("a:whatever")]
        self._startup(h)
        self.assertEqual(h.bridge.sent, [])
        self.assertIsNone(h.daemon.pending)
        self.assertFalse(any("Type into" in m[1]
                             for m in h.telegram.messages))

    def test_drop_retry_recounts_arrivals_between_attempts(self):
        h = Harness()
        h.telegram.pending_updates = [h.make_msg("one")]
        real_drop = h.telegram.delete_webhook_drop_pending
        attempts = []
        def flaky_drop():
            attempts.append(1)
            if len(attempts) == 1:
                # Owner sends another message during the retry window.
                h.telegram.pending_updates.append(h.make_msg("two"))
                raise MuseTGError("Telegram deleteWebhook unreachable")
            real_drop()
        h.telegram.delete_webhook_drop_pending = flaky_drop
        h.daemon.sleeper = lambda delay: None
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertIn("dropped 2 messages", pings[0][1])
        self.assertNotIn("at least", pings[0][1])

    def test_owner_change_between_peek_and_reconcile_silent(self):
        h = Harness()
        h.telegram.pending_updates = [h.make_msg("hello")]
        h.daemon._drop_pending_with_retry()
        state = h.state()
        state.owner_id, state.chat_id = 444, 555
        state.bump()
        h.store.save(state)
        h.daemon.startup_reconcile()
        self.assertFalse(any("dropped" in m[1]
                             for m in h.telegram.messages))

    def test_watch_lost_and_dropped_message_single_ping(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        state = h.state()
        state.paused = True
        state.bump()  # watch invalidated while relay down
        h.store.save(state)
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        h.telegram.pending_updates = [h.make_msg("hello")]
        before = len(h.telegram.messages)
        pings = self._startup(h)
        self.assertEqual(len(pings), 1)
        self.assertIn("watch was lost", pings[0][1])
        self.assertIn("dropped 1 message", pings[0][1])
        restarts = [m for m in h.telegram.messages[before:]
                    if "Relay restarted" in m[1]]
        self.assertEqual(len(restarts), 1)


class StatusDetailTest(unittest.TestCase):
    def test_status_shows_working_foreground_then_last_result(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.clock[0] += 30
        h.msg("/status", date=h.clock[0])
        # No poll observed output yet: honest, not "thinking".
        self.assertIn("Working \u2014 waiting for first output",
                      h.telegram.last_text)
        self.assertIn("Foreground: PowerShell", h.telegram.last_text)
        self.assertNotIn("thinking", h.telegram.last_text)
        h.bridge.screen = "done\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        h.clock[0] += 30
        h.msg("/status", date=h.clock[0])
        self.assertIn("Idle at PowerShell", h.telegram.last_text)
        self.assertIn("Last result: done", h.telegram.last_text)


class StatusIndicatorTest(unittest.TestCase):
    """Headline-first status: working requires observed output."""

    def start_watch(self, h):
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review", date=h.clock[0])
        h.approve()
        self.assertIsNotNone(h.daemon._auto_reply)

    def poll(self, h, screen, advance=muse_tg.AUTO_REPLY_POLL_SECONDS):
        h.bridge.screen = screen
        h.clock[0] += advance
        h.daemon._poll_auto_reply()

    def status_reply(self, h):
        h.msg("/status", date=h.clock[0])
        replies = [m[1] for m in h.telegram.messages
                   if "Details:" in m[1]]
        self.assertTrue(replies)
        return replies[-1]

    def test_working_then_quiet_at_90s_threshold(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        h.clock[0] += 89  # 89s since the observed change
        text = self.status_reply(h)
        self.assertIn("🟡 Working — output changed 1m 29s ago",
                      text)
        self.assertIn("elapsed " + format_duration(
            muse_tg.AUTO_REPLY_POLL_SECONDS + 89), text)
        self.assertIn("Last activity (1m 29s ago): "
                      "compiling module foo", text)
        # Display label only: safety kind is still unknown.
        self.assertIn("Foreground: program running, no prompt "
                      "(prose sends blocked)", text)
        self.assertEqual(h.daemon._last_foreground.kind, "unknown")
        h.clock[0] += 1  # exactly 90s: quiet
        text = self.status_reply(h)
        self.assertIn("🟠 Quiet — no output change for 1m 30s", text)
        self.assertIn("Thinking or stuck — /capture to check", text)

    def test_waiting_for_first_output_then_quiet_no_output(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "PS C:\\scratch> ")  # unchanged baseline
        h.clock[0] += 20
        self.assertIn("waiting for first output",
                      self.status_reply(h))
        # Land at 95s elapsed whatever the poll interval is.
        self.poll(h, "PS C:\\scratch> ",
                  advance=75 - muse_tg.AUTO_REPLY_POLL_SECONDS)
        text = self.status_reply(h)
        self.assertIn("🟠 Quiet — no output yet for 1m 35s", text)
        self.assertIsNotNone(h.daemon._auto_reply)  # did not fire

    def test_waiting_answer_and_paused_precedence(self):
        h = Harness()
        self.start_watch(h)
        h.daemon._waiting_answer = PendingWaitingAnswer(
            nonce="n", choices=(), choices_hash="x", screen_hash="y",
            pane="chris-pc", generation=1, owner_id=OWNER,
            chat_id=CHAT, expires=h.clock[0] + 300)
        category, lines = h.daemon._status_lines(h.state())
        self.assertEqual(category, "waiting")
        self.assertIn("🔴 Waiting for your answer", lines[0])
        state = h.state()
        state.paused = True
        category, lines = h.daemon._status_lines(state)
        self.assertEqual(category, "paused")
        self.assertIn("⏸ Paused", lines[0])
        self.assertNotIn("Working", lines[0])
        category, lines = h.daemon._status_lines(State())
        self.assertEqual(category, "unpaired")
        self.assertIn("Not paired", lines[0])

    def test_idle_shell_agent_unknown_and_busy_headlines(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        self.assertIn("🟢 Idle at PowerShell — safe to send a "
                      "command", self.status_reply(h))
        h.bridge.screen = "ask anything\n❯ "
        h.clock[0] += 10
        self.assertIn("🟢 Idle — agent UI ready",
                      self.status_reply(h))
        h.bridge.screen = "error: something broke"
        h.clock[0] += 10
        text = self.status_reply(h)
        self.assertIn("⚪ Foreground unknown — prose sends will "
                      "ask first", text)
        self.assertIn("Foreground: unknown (prose sends will ask "
                      "first)", text)
        h.bridge.screen = "still working here"
        h.clock[0] += 10
        self.assertIn("🟡 Busy — pane showed working at",
                      self.status_reply(h))

    def test_timeout_resume_headline(self):
        h = Harness()
        self.start_watch(h)
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS + 1
        h.daemon._poll_auto_reply()
        text = self.status_reply(h)
        self.assertIn("🟠 Still working at last check — watch "
                      "timed out", text)
        self.assertIn("Keep waiting", text)

    def test_resumed_watch_change_time_unknown_then_quiet(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        daemon.startup_reconcile()
        self.assertIsNotNone(daemon._auto_reply)
        daemon._poll_auto_reply()  # same screen, first observation
        text = self.status_reply(h)
        self.assertIn("watch resumed, no new output yet", text)
        self.assertNotIn("output changed 0s ago", text)
        self.poll(h, "working\ncompiling module foo", advance=90)
        self.assertIn("🟠 Quiet — no output change for 1m 30s",
                      self.status_reply(h))

    def test_headline_before_details_and_card_matches(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        text = self.status_reply(h)
        self.assertLess(text.index("🟢 Idle"), text.index("Details:"))
        self.assertLess(text.index("Details:"),
                        text.index("paired: yes"))
        self.assertLess(text.index("paused:"),
                        text.index("generation:"))
        card_text = h.telegram.cards[-1][1].text
        self.assertIn("🟢 Idle at PowerShell", card_text)

    def test_duration_formatting(self):
        self.assertEqual(format_duration(0), "0s")
        self.assertEqual(format_duration(45), "45s")
        self.assertEqual(format_duration(130), "2m 10s")
        self.assertEqual(format_duration(3900), "1h 05m")
        self.assertEqual(format_duration(-5), "0s")

    def test_activity_truncation_and_sanitization(self):
        line = activity_line("first\n\x1b[31mred\x07 " + "x" * 200)
        self.assertLessEqual(len(line), muse_tg.ACTIVITY_MAX_CHARS)
        self.assertTrue(line.endswith("..."))
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\x07", line)
        self.assertEqual(activity_line("a\n\n  last   line  "),
                         "last line")
        self.assertEqual(activity_line(""), "")

    def test_activity_never_persisted_in_watch_json(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        raw = (h.home / "watch.json").read_text()
        self.assertNotIn("ACTIVITYSECRET", raw)
        self.assertNotIn("activity", raw)
        record = json.loads(raw)
        self.assertEqual(
            set(record),
            {"version", "pane", "chat_id", "owner_id", "generation",
             "baseline_hash", "started", "deadline", "last_hash",
             "stable", "changed", "resume"})

    def test_unknown_foreground_safety_unchanged(self):
        from muse_tg_ui import classify_foreground
        info = classify_foreground("working\ncompiling module foo")
        self.assertEqual(info.kind, "unknown")
        self.assertEqual(info.label, "unknown")

    def test_pinned_card_age_refresh_at_most_every_30s(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])  # create pinned card
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        h.daemon._status_refreshed_at = h.clock[0]
        edits = len(h.telegram.edits)
        h.clock[0] += 29
        h.daemon._maybe_refresh_status()
        self.assertEqual(len(h.telegram.edits), edits)
        h.clock[0] += 1  # 30s: age tick lands
        h.daemon._maybe_refresh_status()
        self.assertEqual(len(h.telegram.edits), edits + 1)
        self.assertIn("output changed 30s ago",
                      h.telegram.edits[-1][2].text)
        h.daemon._maybe_refresh_status()  # immediate repeat: no edit
        self.assertEqual(len(h.telegram.edits), edits + 1)


class StatusBlockerFixTest(unittest.TestCase):
    """Senior-review NO-GO regressions: honest idle, audited and
    expiring activity disclosure, resumed-watch age honesty."""

    def start_watch(self, h):
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review", date=h.clock[0])
        h.approve()
        self.assertIsNotNone(h.daemon._auto_reply)

    def poll(self, h, screen, advance=muse_tg.AUTO_REPLY_POLL_SECONDS):
        h.bridge.screen = screen
        h.clock[0] += advance
        h.daemon._poll_auto_reply()

    def status_reply(self, h):
        h.msg("/status", date=h.clock[0])
        replies = [m[1] for m in h.telegram.messages
                   if "Details:" in m[1]]
        self.assertTrue(replies)
        return replies[-1]

    def pinned_text(self, h):
        if h.telegram.edits:
            return h.telegram.edits[-1][2].text
        return h.telegram.cards[-1][1].text

    # Blocker 1: idle headline must not lie.
    def test_agent_busy_and_waiting_headlines_not_idle(self):
        h = Harness()
        h.bridge.screen = "thinking hard\nesc to interrupt"
        text = self.status_reply(h)
        self.assertIn("🟡 Agent busy", text)
        self.assertNotIn("Idle", text)
        self.assertNotIn("🟢 idle", self.pinned_text(h))
        h.bridge.screen = "Overwrite file? [y/n]"
        h.clock[0] += 10
        text = self.status_reply(h)
        self.assertIn("🔴 Waiting prompt on screen", text)
        self.assertNotIn("Idle", text)
        h.bridge.screen = "ask anything\n❯ "
        h.clock[0] += 10
        self.assertIn("🟢 Idle — agent UI ready",
                      self.status_reply(h))

    def test_partial_shell_input_not_idle_bare_prompt_is(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> git sta"
        text = self.status_reply(h)
        self.assertIn("🟠 PowerShell prompt has partial input", text)
        self.assertNotIn("safe to send", text)
        self.assertIn("partial input typed", text)
        self.assertNotIn("🟢 idle", self.pinned_text(h))
        h.bridge.screen = "PS C:\\scratch> "
        h.clock[0] += 10
        self.assertIn("🟢 Idle at PowerShell — safe to send",
                      self.status_reply(h))

    def test_unknown_foreground_header_not_green_idle(self):
        h = Harness()
        h.bridge.screen = "error: something broke"
        text = self.status_reply(h)
        self.assertIn("⚪ Foreground unknown", text)
        self.assertIn("⚪ unknown", self.pinned_text(h))
        self.assertNotIn("🟢 idle", self.pinned_text(h))

    def test_stale_foreground_check_caveated(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        self.status_reply(h)
        h.clock[0] += muse_tg.STATUS_FOREGROUND_STALE_SECONDS + 1
        category, lines = h.daemon._status_lines(h.state())
        self.assertEqual(category, "idle-shell")
        self.assertIn("may be stale", lines[0])

    # Blocker 2: activity disclosure audited, expiring, cleared.
    def test_status_refresh_activity_audited_hash_only(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])  # create pinned card
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        h.clock[0] += muse_tg.STATUS_REFRESH_SECONDS
        h.daemon._maybe_refresh_status()
        self.assertIn("ACTIVITYSECRET", self.pinned_text(h))
        audit_raw = (h.home / "audit.jsonl").read_text()
        self.assertIn('"status_activity"', audit_raw)
        self.assertNotIn("ACTIVITYSECRET", audit_raw)

    def test_activity_suppressed_when_audit_fails(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        real_record = h.audit.record

        def boom(event, *args, **kwargs):
            if event == "status_activity":
                raise MuseTGError("audit not writable")
            return real_record(event, *args, **kwargs)
        h.daemon.audit.record = boom
        text = self.status_reply(h)
        self.assertIn("Working", text)  # headline still answers
        self.assertNotIn("ACTIVITYSECRET", text)
        self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h))

    def test_activity_expires_after_finish_and_card_edited(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.assertIsNone(h.daemon._auto_reply)  # finished
        self.assertIn("Last activity", self.pinned_text(h))
        h.clock[0] += muse_tg.STATUS_ACTIVITY_TTL_SECONDS + 1
        h.daemon._maybe_refresh_status()
        self.assertEqual(h.daemon._last_activity, "")
        self.assertNotIn("Last activity", self.pinned_text(h))

    def test_unpair_and_kill_clear_pinned_activity(self):
        for command in ("/unpair yes", "/kill"):
            h = Harness()
            h.bridge.screen = "PS C:\\scratch> "
            h.msg("/status", date=h.clock[0])
            self.start_watch(h)
            self.poll(h, "working\nACTIVITYSECRET compiling")
            h.clock[0] += muse_tg.STATUS_REFRESH_SECONDS
            h.daemon._maybe_refresh_status()
            self.assertIn("ACTIVITYSECRET", self.pinned_text(h))
            h.msg(command, date=h.clock[0])
            self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h),
                             command)
            self.assertEqual(h.daemon._last_activity, "")

    def test_local_pause_and_unpair_reconcile_clears_card(self):
        for local in ("pause", "unpair"):
            h = Harness()
            h.bridge.screen = "PS C:\\scratch> "
            h.msg("/status", date=h.clock[0])
            self.start_watch(h)
            self.poll(h, "working\nACTIVITYSECRET compiling")
            h.clock[0] += muse_tg.STATUS_REFRESH_SECONDS
            h.daemon._maybe_refresh_status()
            self.assertIn("ACTIVITYSECRET", self.pinned_text(h))
            state = h.state()  # local CLI in another terminal
            if local == "pause":
                state.paused = True
            else:
                state.owner_id = state.chat_id = None
                state.status_message_id = None
                state.paused = True
            state.bump()
            h.store.save(state)
            h.daemon._maybe_refresh_status()
            self.assertIsNone(h.daemon._auto_reply, local)
            self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h),
                             local)

    # Blocker 3: resumed-watch ages must not lie.
    def test_resumed_watch_changed_while_down_age_unknown(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        daemon.startup_reconcile()
        self.poll(h, "working\nlinking module bar")
        text = self.status_reply(h)
        self.assertIn("output changed while relay was down", text)
        self.assertIn("Last activity (age unknown): "
                      "linking module bar", text)
        self.assertNotIn("0s ago", text)

    def test_resumed_watch_same_screen_activity_age_unknown(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        h.daemon = daemon
        daemon.startup_reconcile()
        daemon._poll_auto_reply()  # same screen, first observation
        text = self.status_reply(h)
        self.assertIn("watch resumed, no new output yet", text)
        self.assertIn("Last activity (age unknown)", text)
        self.assertNotIn("0s ago", text)

    def test_keep_waiting_clears_daemon_activity_age_unknown(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS
        h.daemon._poll_auto_reply()  # timeout card
        self.assertIn("Still working", h.telegram.last_text)
        self.assertEqual(h.daemon._last_activity,
                         "ACTIVITYSECRET compiling")
        h.tap(h.pending_buttons()[0][1])  # Keep waiting
        self.assertEqual(h.daemon._last_activity, "")
        self.poll(h, "working\nlinking module bar")
        text = self.status_reply(h)
        self.assertIn("output changed while watch was timed out",
                      text)
        self.assertIn("Last activity (age unknown)", text)
        self.assertNotIn("ACTIVITYSECRET", text)

    def test_failed_status_edit_retries_category_change(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])  # pinned, idle-shell
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        real_edit = h.telegram.edit_card

        def boom(chat_id, message_id, card):
            raise RuntimeError("telegram 429")
        h.telegram.edit_card = boom
        h.daemon._status_category = "idle-shell"
        h.daemon._refresh_status_if_state_changed(h.state())
        # Failed edit must not stamp the new category.
        self.assertEqual(h.daemon._status_category, "idle-shell")
        h.telegram.edit_card = real_edit
        # Backoff: an immediate category refresh must not hammer a
        # 429; the retry lands once the backoff window passes.
        h.daemon._refresh_status_if_state_changed(h.state())
        self.assertEqual(h.daemon._status_category, "idle-shell")
        h.clock[0] += muse_tg.STATUS_RETRY_INITIAL_SECONDS
        h.daemon._maybe_refresh_status()
        self.assertEqual(h.daemon._status_category, "working")
        self.assertIn("Working", self.pinned_text(h))


class StatusResidualFixTest(unittest.TestCase):
    """Re-review residuals: coalesced resurrection (UI tests),
    set-pane evidence, single-shot activity clearing, and
    keep-waiting change claims."""

    def start_watch(self, h):
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review", date=h.clock[0])
        h.approve()
        self.assertIsNotNone(h.daemon._auto_reply)

    def poll(self, h, screen, advance=muse_tg.AUTO_REPLY_POLL_SECONDS):
        h.bridge.screen = screen
        h.clock[0] += advance
        h.daemon._poll_auto_reply()

    def pinned_text(self, h):
        if h.telegram.edits:
            return h.telegram.edits[-1][2].text
        return h.telegram.cards[-1][1].text

    def pin_activity(self, h):
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])  # create pinned card
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        h.clock[0] += muse_tg.STATUS_REFRESH_SECONDS
        h.daemon._maybe_refresh_status()
        self.assertIn("ACTIVITYSECRET", self.pinned_text(h))

    # Residual 2: set-pane must not headline new pane from old evidence.
    def test_local_set_pane_clears_foreground_evidence(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        self.assertIn("Idle at PowerShell", self.pinned_text(h))
        h.daemon._last_result = ("done", h.clock[0])
        state = h.state()  # local set-pane in another terminal
        state.pane = "other-pane"
        state.bump()
        h.store.save(state)
        h.daemon._maybe_refresh_status()
        self.assertNotIn("Idle at PowerShell", self.pinned_text(h))
        self.assertIn("not checked yet", self.pinned_text(h))
        category, lines = h.daemon._status_lines(h.state())
        self.assertEqual(category, "unchecked")
        self.assertIsNone(h.daemon._last_result)
        self.assertIsNone(h.daemon._last_foreground)

    def test_status_ignores_evidence_for_other_pane(self):
        # Set-pane landing before the next poll/reconcile: status
        # rendering itself must not reuse old-pane evidence/watch.
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        state = h.state()
        state.pane = "other-pane"
        state.bump()
        category, lines = h.daemon._status_lines(state)
        self.assertEqual(category, "unchecked")
        self.assertNotIn("Idle", lines[0])

    # Residual 3a: local unpair while daemon down -> startup clear.
    def test_local_unpair_while_down_cleared_at_startup(self):
        h = Harness()
        self.pin_activity(h)
        message_id = h.state().status_message_id
        self.assertIsNotNone(message_id)
        # Local CLI unpair; daemon never sees it (down).
        self.assertEqual(
            muse_tg.main(["--home", str(h.home), "unpair"]), 0)
        state = h.state()
        self.assertFalse(state.paired)
        self.assertEqual(state.pending_status_clears,
                         [(CHAT, message_id)])
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        daemon.startup_reconcile()
        self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h))
        self.assertIn("Unpaired", self.pinned_text(h))
        self.assertEqual(h.state().pending_status_clears, [])

    def test_owner_chat_change_reconcile_clears_old_card(self):
        h = Harness()
        self.pin_activity(h)
        state = h.state()  # unpair+re-pair inside one poll cycle
        state.owner_id, state.chat_id = 333, 444
        state.bump()
        h.store.save(state)
        h.daemon._maybe_refresh_status()
        old_edits = [e for e in h.telegram.edits if e[0] == CHAT]
        self.assertTrue(old_edits)
        self.assertNotIn("ACTIVITYSECRET", old_edits[-1][2].text)
        self.assertIn("pairing changed", old_edits[-1][2].text)
        new_cards = [c for c in h.telegram.cards if c[0] == 444]
        self.assertTrue(new_cards)
        self.assertNotIn("ACTIVITYSECRET", new_cards[-1][1].text)
        self.assertNotIn("Idle at PowerShell",
                         new_cards[-1][1].text)
        self.assertIsNone(h.daemon._last_foreground)

    def test_repair_new_owner_clears_old_card_and_evidence(self):
        h = Harness()
        self.pin_activity(h)
        state = h.state()  # local unpair + fresh pairing code
        state.owner_id = state.chat_id = None
        state.paused = True
        state.pairing_hash = _sha256("new-code")
        state.pairing_expires = h.clock[0] + 600
        state.bump()
        h.store.save(state)
        h.msg("/start new-code", user=333, chat=444,
              date=h.clock[0])
        old_edits = [e for e in h.telegram.edits if e[0] == CHAT]
        self.assertTrue(old_edits)
        self.assertNotIn("ACTIVITYSECRET", old_edits[-1][2].text)
        new_cards = [c for c in h.telegram.cards if c[0] == 444]
        self.assertTrue(new_cards)
        self.assertNotIn("ACTIVITYSECRET", new_cards[-1][1].text)
        self.assertNotIn("Idle at PowerShell",
                         new_cards[-1][1].text)

    # Residual 3b: failed clear/expiry edits retry with backoff.
    def test_failed_unpair_clear_retries_after_429(self):
        h = Harness()
        self.pin_activity(h)
        real_edit = h.telegram.edit_card
        h.telegram.edit_card = lambda *a: (_ for _ in ()).throw(
            RuntimeError("telegram 429"))
        h.msg("/unpair yes", date=h.clock[0])
        self.assertFalse(h.state().paired)
        self.assertEqual(len(h.state().pending_status_clears), 1)
        self.assertIn("ACTIVITYSECRET", self.pinned_text(h))
        h.telegram.edit_card = real_edit
        h.daemon._maybe_refresh_status()  # still backing off
        self.assertIn("ACTIVITYSECRET", self.pinned_text(h))
        h.clock[0] += muse_tg.STATUS_RETRY_INITIAL_SECONDS
        h.daemon._maybe_refresh_status()
        self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h))
        self.assertIn("Unpaired", self.pinned_text(h))
        self.assertEqual(h.state().pending_status_clears, [])

    def test_failed_clear_survives_restart(self):
        h = Harness()
        self.pin_activity(h)
        h.telegram.edit_card = lambda *a: (_ for _ in ()).throw(
            RuntimeError("telegram 429"))
        h.msg("/unpair yes", date=h.clock[0])
        self.assertEqual(len(h.state().pending_status_clears), 1)
        # Restart before the backoff retry: persisted ids seed it.
        real_edits = []
        h.telegram.edit_card = lambda chat, mid, card: \
            real_edits.append((chat, mid, card))
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        daemon.startup_reconcile()
        self.assertTrue(real_edits)
        self.assertNotIn("ACTIVITYSECRET", real_edits[-1][2].text)
        self.assertEqual(h.state().pending_status_clears, [])

    def test_failed_expiry_edit_retries_after_429(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.assertIsNone(h.daemon._auto_reply)
        self.assertIn("Last activity", self.pinned_text(h))
        real_edit = h.telegram.edit_card
        h.telegram.edit_card = lambda *a: (_ for _ in ()).throw(
            RuntimeError("telegram 429"))
        h.clock[0] += muse_tg.STATUS_ACTIVITY_TTL_SECONDS + 1
        h.daemon._maybe_refresh_status()
        # Expiry edit failed: activity line still pinned.
        self.assertIn("Last activity", self.pinned_text(h))
        h.telegram.edit_card = real_edit
        h.clock[0] += muse_tg.STATUS_RETRY_INITIAL_SECONDS
        h.daemon._maybe_refresh_status()
        self.assertNotIn("Last activity", self.pinned_text(h))

    # Residual 4: keep-waiting on an unchanged screen claims no change.
    def test_keep_waiting_same_screen_no_change_claim(self):
        h = Harness()
        self.start_watch(h)
        self.poll(h, "working\ncompiling module foo")
        h.clock[0] += muse_tg.AUTO_REPLY_TIMEOUT_SECONDS
        h.daemon._poll_auto_reply()  # timeout, same screen
        self.assertIn("Still working", h.telegram.last_text)
        h.tap(h.pending_buttons()[0][1])  # Keep waiting
        self.poll(h, "working\ncompiling module foo")
        self.assertFalse(h.daemon._auto_reply.changed_while_down)
        category, lines = h.daemon._status_lines(h.state())
        self.assertNotIn("changed while watch was timed out",
                         "\n".join(lines))
        self.assertIn("no new output yet", lines[0])

    # Nits: pending-approval headline agrees with WAITING header.
    def test_pending_approval_headline_not_idle(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("echo hello", date=h.clock[0])
        self.assertIsNotNone(h.daemon.pending)
        category, lines = h.daemon._status_lines(h.state())
        self.assertEqual(category, "approval-pending")
        self.assertIn("Approval pending", lines[0])
        self.assertNotIn("Idle", lines[0])
        _cat, card = h.daemon._status_card(h.state())
        self.assertIn("waiting-for-you", card.text)
        self.assertNotIn("🟢 idle", card.text)

    def test_owner_change_failed_clear_retries_new_card_intact(self):
        h = Harness()
        self.pin_activity(h)
        real_edit = h.telegram.edit_card
        failing = [True]

        def flaky(chat_id, message_id, card):
            if failing[0] and chat_id == CHAT:
                raise RuntimeError("telegram 429")
            return real_edit(chat_id, message_id, card)
        h.telegram.edit_card = flaky
        state = h.state()
        state.owner_id, state.chat_id = 333, 444
        state.bump()
        h.store.save(state)
        h.daemon._maybe_refresh_status()
        # Old clear failed and is pending; new owner's card exists.
        self.assertEqual(len(h.state().pending_status_clears), 1)
        new_cards = [c for c in h.telegram.cards if c[0] == 444]
        self.assertTrue(new_cards)
        failing[0] = False
        h.clock[0] += muse_tg.STATUS_RETRY_INITIAL_SECONDS
        h.daemon._maybe_refresh_status()
        old_edits = [e for e in h.telegram.edits if e[0] == CHAT]
        self.assertNotIn("ACTIVITYSECRET", old_edits[-1][2].text)
        self.assertEqual(h.state().pending_status_clears, [])
        # New owner's manager/card survived the old clear retry.
        self.assertIsNotNone(h.daemon._status_mgr)
        self.assertEqual(h.daemon._status_mgr.chat_id, 444)

    def test_same_owner_repair_overwrites_card_no_pending_clear(self):
        h = Harness()
        self.pin_activity(h)
        message_id = h.state().status_message_id
        state = h.state()
        state.owner_id = state.chat_id = None
        state.paused = True
        pair = (CHAT, message_id)
        state.pending_status_clears.append(pair)
        state.pairing_hash = _sha256("again-code")
        state.pairing_expires = h.clock[0] + 600
        state.bump()
        h.store.save(state)
        h.msg("/start again-code", date=h.clock[0])
        self.assertTrue(h.state().paired)
        self.assertEqual(h.state().pending_status_clears, [])
        self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h))

    # Round 3 blocker 1: pin failure must not block status edits.
    def test_expiry_edit_lands_despite_pin_refusal(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        self.start_watch(h)
        self.poll(h, "working\nACTIVITYSECRET compiling")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.poll(h, "ACTIVITYSECRET done\nPS C:\\scratch> ")
        self.assertIsNone(h.daemon._auto_reply)
        self.assertIn("Last activity", self.pinned_text(h))
        # Card adopted unpinned and Telegram refuses every pin:
        # the expiry edit must still land.
        h.daemon._status_mgr._pinned = False
        h.telegram.pin_message = lambda *a: (_ for _ in ()).throw(
            RuntimeError("not enough rights to pin"))
        h.clock[0] += muse_tg.STATUS_ACTIVITY_TTL_SECONDS + 1
        h.daemon._maybe_refresh_status()
        self.assertNotIn("Last activity", self.pinned_text(h))
        self.assertNotIn("ACTIVITYSECRET", self.pinned_text(h))

    def test_adopted_dead_card_pin_not_found_recreates(self):
        h = Harness()
        state = h.state()  # card deleted while daemon was down
        state.status_chat_id, state.status_message_id = CHAT, 4242
        h.store.save(state)
        real_pin = h.telegram.pin_message

        def pin(chat_id, message_id):
            if message_id == 4242:
                raise RuntimeError(
                    "Bad Request: message to pin not found")
            return real_pin(chat_id, message_id)
        h.telegram.pin_message = pin
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("/status", date=h.clock[0])
        new_id = h.state().status_message_id
        self.assertIsNotNone(new_id)
        self.assertNotEqual(new_id, 4242)
        self.assertEqual(h.daemon._status_mgr.message_id, new_id)
        self.assertIn((CHAT, new_id), h.telegram.pins)
        self.assertEqual(h.state().pending_status_clears, [])

    # Round 3 blocker 2: Telegram unpair prefers the manager id.
    def test_telegram_unpair_clears_manager_card_state_id_none(self):
        h = Harness()
        self.pin_activity(h)
        manager_id = h.daemon._status_mgr.message_id
        self.assertIsNotNone(manager_id)
        state = h.state()  # divergence: manager holds it, state None
        state.status_message_id = None
        state.status_chat_id = None
        h.store.save(state)
        h.msg("/unpair yes", date=h.clock[0])
        self.assertFalse(h.state().paired)
        clears = [e for e in h.telegram.edits
                  if e[0] == CHAT and e[1] == manager_id]
        self.assertTrue(clears)
        self.assertIn("Unpaired", clears[-1][2].text)
        self.assertNotIn("ACTIVITYSECRET", clears[-1][2].text)
        self.assertEqual(h.state().pending_status_clears, [])

    # Final residual: Telegram unpair must clear a persisted card
    # in its own (divergent) chat, not the current chat.
    def test_telegram_unpair_clears_divergent_status_chat(self):
        h = Harness()
        self.assertIsNone(h.daemon._status_mgr)
        state = h.state()  # card lives in a previous chat
        state.status_chat_id, state.status_message_id = 333, 4242
        h.store.save(state)
        h.msg("/unpair yes", date=h.clock[0])
        self.assertFalse(h.state().paired)
        clears = [e for e in h.telegram.edits if e[1] == 4242]
        self.assertEqual([e[0] for e in clears], [333])
        self.assertIn("Unpaired", clears[-1][2].text)
        self.assertEqual(h.state().pending_status_clears, [])

    def test_telegram_unpair_failed_divergent_clear_pends_own_chat(self):
        h = Harness()
        self.assertIsNone(h.daemon._status_mgr)
        state = h.state()
        state.status_chat_id, state.status_message_id = 333, 4242
        h.store.save(state)
        real_edit = h.telegram.edit_card

        def flaky_edit(chat_id, message_id, card):
            if (chat_id, message_id) == (333, 4242):
                raise RuntimeError("telegram 429")
            return real_edit(chat_id, message_id, card)
        h.telegram.edit_card = flaky_edit
        h.msg("/unpair yes", date=h.clock[0])
        self.assertFalse(h.state().paired)
        self.assertEqual(h.state().pending_status_clears,
                         [(333, 4242)])

    # Cheap (a): CLI save must not clobber daemon bookkeeping.
    def test_cli_set_pane_preserves_daemon_pending_clear(self):
        h = Harness()
        real_record = muse_tg.AuditLog.record

        def record_then_bookkeep(self_audit, *args, **kwargs):
            # Daemon records a pending clear (no generation bump)
            # between the CLI load and its save.
            fresh = h.store.load()
            fresh.pending_status_clears.append((CHAT, 777))
            fresh.status_chat_id, fresh.status_message_id = CHAT, 888
            h.store.save(fresh)
            return real_record(self_audit, *args, **kwargs)
        muse_tg.AuditLog.record = record_then_bookkeep
        try:
            rc = muse_tg.main(
                ["--home", str(h.home), "set-pane", "other-pane"])
        finally:
            muse_tg.AuditLog.record = real_record
        self.assertEqual(rc, 0)
        state = h.state()
        self.assertEqual(state.pane, "other-pane")
        self.assertEqual(state.pending_status_clears, [(CHAT, 777)])
        self.assertEqual(state.status_message_id, 888)

    def test_cli_unpair_save_merges_fresh_card_as_pending_clear(self):
        h = Harness()
        cli_state = h.state()  # CLI copy, loaded before bookkeeping
        fresh = h.store.load()  # daemon bookkeeping, same generation
        fresh.status_chat_id, fresh.status_message_id = CHAT, 888
        fresh.pending_status_clears.append((CHAT, 777))
        h.store.save(fresh)
        cli_state.owner_id = cli_state.chat_id = None
        cli_state.status_message_id = None
        cli_state.status_chat_id = None
        cli_state.paused = True
        cli_state.bump()
        muse_tg._save_preserving_bookkeeping(
            h.store, cli_state, preserve_status_ids=False)
        state = h.state()
        self.assertIsNone(state.status_message_id)
        self.assertEqual(sorted(state.pending_status_clears),
                         [(CHAT, 777), (CHAT, 888)])

    def test_pending_clears_state_roundtrip_and_legacy(self):
        state = State(owner_id=OWNER, chat_id=CHAT, pane="p",
                      status_chat_id=CHAT, status_message_id=42,
                      pending_status_clears=[(CHAT, 41), (999, 7)])
        loaded = State.from_dict(state.to_dict())
        self.assertEqual(loaded.status_chat_id, CHAT)
        self.assertEqual(loaded.pending_status_clears,
                         [(CHAT, 41), (999, 7)])
        legacy = state.to_dict()
        for key in ("status_chat_id", "pending_status_clears"):
            legacy.pop(key)
        loaded = State.from_dict(legacy)
        self.assertIsNone(loaded.status_chat_id)
        self.assertEqual(loaded.pending_status_clears, [])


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


class FullOutputCallbackTest(unittest.TestCase):
    def test_done_full_output_beyond_raw_tail_cap(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        # Realistic 40-line capture windows stitching past the
        # 100-line raw-tail cap.
        for start, end in ((1, 39), (30, 68), (59, 97), (88, 126),
                           (117, 155), (146, 184)):
            tail = (["PS C:\\scratch> "] if end == 184
                    else [f"working {end}"])
            h.bridge.screen = "\n".join(
                [f"finding line {i} " + "x" * 40
                 for i in range(start, end + 1)] + tail)
            for _ in range(2 if end == 184 else 1):
                h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
                h.daemon._poll_auto_reply()
        self.assertIn("Done", h.telegram.last_text)
        self.assertIn("Full output has all", h.telegram.last_text)
        card = h.telegram.cards[-1][1]
        buttons = [b for row in card.buttons for b in row]
        full = [d for label, d in buttons
                if label == "📄 Full output"][0]
        h.tap(full)
        seen = [h.telegram.edits[-1][2].text]
        for _ in range(20):
            buttons = [b for row in h.telegram.edits[-1][2].buttons
                       for b in row]
            nxt = [d for label, d in buttons
                   if label.startswith("Next")]
            if not nxt or "finding line 184 " in seen[-1]:
                break
            h.tap(nxt[0])
            seen.append(h.telegram.edits[-1][2].text)
        joined = "\n".join(seen)
        self.assertIn("finding line 1 ", joined)
        self.assertIn("finding line 184 ", joined)
        self.assertIn("captured lines", joined)
        # Full reveal is generation/pause-bound like Raw tail.
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        edits = len(h.telegram.edits)
        h.tap(full)
        self.assertEqual(len(h.telegram.edits), edits)
        self.assertIn("Stale", h.telegram.callbacks[-1][1])

    def test_full_edit_failure_reverts_state_and_toasts_truth(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.bridge.screen = "Grade: A ship it\nPS C:\\scratch> "
        for _ in range(2):
            h.clock[0] += muse_tg.AUTO_REPLY_POLL_SECONDS
            h.daemon._poll_auto_reply()
        card = h.telegram.cards[-1][1]
        buttons = [b for row in card.buttons for b in row]
        full = [d for label, d in buttons
                if label == "📄 Full output"][0]

        def failing_edit(*args):
            raise RuntimeError("telegram rejected")
        h.telegram.edit_card = failing_edit
        h.tap(full)
        self.assertIn("Couldn't update", h.telegram.callbacks[-1][1])
        entry = next(iter(h.daemon._result_cards.values()))
        self.assertFalse(entry[0].full_shown)

    def test_forged_full_on_capture_card_no_reveal(self):
        h = Harness()
        h.bridge.screen = "line1\nline2\n"
        h.msg("/capture")
        nonce = h.pending_buttons()[0][1].split(":", 1)[1]
        edits = len(h.telegram.edits)
        h.tap(f"f:{nonce}")
        self.assertEqual(len(h.telegram.edits), edits)
        self.assertIn("No full output", h.telegram.callbacks[-1][1])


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
        before = len(h.telegram.messages)
        daemon.startup_reconcile()
        # No plain restart notice before the fresh card.
        self.assertFalse(any("Relay restarted" in m[1]
                             for m in h.telegram.messages[before:]))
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

    def test_lost_watch_reported_after_silent_resume(self):
        h = Harness()
        h.bridge.screen = "PS C:\\scratch> "
        h.msg("opencode.cmd run review")
        h.approve()
        h.daemon.startup_reconcile()  # resumed silently
        state = h.state()
        state.paused = True
        state.bump()
        h.store.save(state)
        daemon = Daemon(h.store, h.audit, h.telegram, h.bridge,
                        clock=lambda: h.clock[0])
        daemon.startup_reconcile()  # real loss still pings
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


class DetachedStartStopTest(unittest.TestCase):
    def test_state_stop_generation_roundtrip_and_legacy(self):
        state = State(generation=3, stop_generation=3)
        loaded = State.from_dict(state.to_dict())
        self.assertEqual(loaded.stop_generation, 3)
        legacy = state.to_dict()
        del legacy["stop_generation"]
        self.assertEqual(State.from_dict(legacy).stop_generation, 0)
        legacy["stop_generation"] = -1
        with self.assertRaises(MuseTGError):
            State.from_dict(legacy)

    def test_stop_cli_pauses_and_requests_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            store = StateStore(home)
            store.save(State(owner_id=OWNER, chat_id=CHAT, pane="p",
                             paused=False, generation=1))
            out = io.StringIO()
            import contextlib
            with contextlib.redirect_stdout(out):
                rc = muse_tg.main(["--home", str(home), "stop"])
            self.assertEqual(rc, 0)
            state = store.load()
            self.assertTrue(state.paused)
            self.assertEqual(state.stop_generation, state.generation)
            self.assertIn("No daemon was running", out.getvalue())

    def test_daemon_exits_on_local_stop(self):
        h2 = Harness()
        orig = h2.telegram.get_updates
        calls = [0]
        def get_updates(offset, timeout=30):
            calls[0] += 1
            if calls[0] == 1:
                st = h2.state()
                st.paused = True
                st.bump()
                st.stop_generation = st.generation
                h2.store.save(st)
            return []
        h2.telegram.get_updates = get_updates
        self.assertEqual(h2.daemon.run_forever(poll_timeout=0), 0)

    def test_start_refuses_without_token_and_when_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            err = io.StringIO()
            import contextlib
            with contextlib.redirect_stderr(err):
                rc = muse_tg.main(["--home", str(home), "start"])
            self.assertEqual(rc, 2)
            self.assertIn("no stored token", err.getvalue())
            # Token present but daemon lock held: refuse second poller.
            TokenStore(home).path.write_bytes(b"blob")
            lock = FileLock(home / "daemon.lock").acquire()
            try:
                self.assertTrue(muse_tg._daemon_running(home))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = muse_tg.main(["--home", str(home), "start"])
                self.assertEqual(rc, 2)
                self.assertIn("already running", err.getvalue())
            finally:
                lock.release()
            self.assertFalse(muse_tg._daemon_running(home))

    def test_spawn_detached_child_exit_reports_log_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # No token/state: child `run` fails fast, log tail surfaces.
            with self.assertRaises(MuseTGError) as ctx:
                muse_tg._spawn_detached(home, None, None)
            self.assertIn("exited during startup", str(ctx.exception))


class SetupWizardTest(unittest.TestCase):
    def _fake_main(self, home, calls, fail_on=None):
        def fake(argv):
            calls.append(list(argv))
            cmd = argv[2]
            if cmd == fail_on:
                return 2
            store = StateStore(home)
            state = store.load()
            if cmd == "login":
                TokenStore(home).path.parent.mkdir(parents=True,
                                                   exist_ok=True)
                TokenStore(home).path.write_bytes(b"blob")
                state.bot_username = argv[argv.index(
                    "--expect-username") + 1]
                store.save(state)
            elif cmd == "set-pane":
                state.pane = argv[3]
                state.bump()
                store.save(state)
            elif cmd == "pair":
                pass  # pairing completes when owner sends the code
            elif cmd == "resume":
                state.paused = False
                state.bump()
                store.save(state)
            elif cmd == "start":
                pass
            return 0
        return fake

    def test_fresh_setup_runs_all_steps(self):
        import contextlib
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            calls = []
            answers = iter(["my_bot", "1"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = muse_tg._run_setup(
                    home, bridge=MockBridge(),
                    input_fn=lambda prompt: next(answers),
                    main_fn=self._fake_main(home, calls))
            self.assertEqual(rc, 0)
            self.assertEqual([c[2] for c in calls],
                             ["login", "set-pane", "pair", "start"])
            self.assertIn("--expect-username", calls[0])
            self.assertIn("my_bot", calls[0])
            self.assertEqual(calls[1][3], "session:mock-scratch")
            self.assertIn("--force", calls[2])
            self.assertIn("Setup complete", out.getvalue())

    def test_idempotent_already_done_skips(self):
        import contextlib
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(
                owner_id=OWNER, chat_id=CHAT, pane="session:x",
                paused=True, generation=3, bot_username="my_bot"))
            TokenStore(home).path.write_bytes(b"blob")
            calls = []
            def no_input(prompt):
                raise AssertionError("must not prompt when done")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = muse_tg._run_setup(
                    home, bridge=MockBridge(), input_fn=no_input,
                    main_fn=self._fake_main(home, calls))
            self.assertEqual(rc, 0)
            # Only resume (paired+paused) and start remain.
            self.assertEqual([c[2] for c in calls], ["resume", "start"])
            self.assertIn("[skip] token", out.getvalue())
            self.assertIn("[skip] pane", out.getvalue())
            self.assertIn("[skip] already paired", out.getvalue())

    def test_doctor_failure_fails_loud_before_login(self):
        class BadBridge(MockBridge):
            def doctor(self):
                return {"ok": False, "error": "rex binary not found",
                        "hints": ["install Rex"]}
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            calls = []
            with self.assertRaises(MuseTGError) as ctx:
                muse_tg._run_setup(
                    home, bridge=BadBridge(),
                    input_fn=lambda p: "my_bot",
                    main_fn=self._fake_main(home, calls))
            self.assertIn("rex binary not found", str(ctx.exception))
            self.assertIn("muse-tg doctor", str(ctx.exception))
            self.assertEqual(calls, [])

    def test_no_sessions_and_bad_choice_fail_loud(self):
        class EmptyBridge(MockBridge):
            def sessions(self):
                return []
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            TokenStore(home).path.write_bytes(b"blob")
            with self.assertRaises(MuseTGError) as ctx:
                muse_tg._run_setup(
                    home, bridge=EmptyBridge(),
                    input_fn=lambda p: "1",
                    main_fn=self._fake_main(home, []))
            self.assertIn("rex new scratch", str(ctx.exception))
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            TokenStore(home).path.write_bytes(b"blob")
            with self.assertRaises(MuseTGError) as ctx:
                muse_tg._run_setup(
                    home, bridge=MockBridge(),
                    input_fn=lambda p: "99",
                    main_fn=self._fake_main(home, []))
            self.assertIn("invalid choice", str(ctx.exception))

    def test_step_failure_stops_with_rerun_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            StateStore(home).save(State(generation=1))
            calls = []
            with self.assertRaises(MuseTGError) as ctx:
                muse_tg._run_setup(
                    home, bridge=MockBridge(),
                    input_fn=lambda p: "my_bot",
                    main_fn=self._fake_main(home, calls,
                                            fail_on="login"))
            self.assertIn("setup stopped at login", str(ctx.exception))
            self.assertEqual([c[2] for c in calls], ["login"])
