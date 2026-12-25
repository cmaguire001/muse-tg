"""Offline tests for the 5 Telegram UI slices. Fake transport only;
no Telegram, no Rex, no token, live relay untouched."""
import unittest

from muse_tg_ui import (
    ApprovalCard, Card, PaneState, ResultCard, StatusCardManager,
    Verdict, VerdictLevel, callback_toast, clean_pane_text,
    extract_summary, produce_verdict, render_status_card,
    detect_waiting_choices, rule_based_verdict, tail_lines,
)

# Golden fixtures (slice 1): representative captures -> expected text.
DEEPSEEK_RAW = (
    "\x1b[36m╭─ opencode ─╮\x1b[0m\n"
    "│ Reviewing diff… │\n"
    "│ No blocker. 1 nit: missing default-path test. │\n"
    "╰──────────────╯\n"
    "⠋\n⠙\n"
    "\n\n\n"
    "Done → 42s\n")
DEEPSEEK_CLEAN = (
    "opencode\n"
    "Reviewing diff…\n"
    "No blocker. 1 nit: missing default-path test.\n"
    "\n"
    "Done → 42s")

POWERSHELL_RAW = "PS C:\\Users\\you> echo hi\r\nhi\r\nPS C:\\Users\\you> \r\n"
BOX_MENU_RAW = "┌─────────┐\n│ 1. Yes  │\n│ 2. No   │\n└─────────┘\n"


class FakeTransport:
    def __init__(self):
        self.sent, self.edited, self.pinned, self.toasts = [], [], [], []
        self._next = 100

    def send(self, chat_id, card):
        self._next += 1
        self.sent.append((chat_id, card))
        return self._next

    def edit(self, chat_id, message_id, card):
        self.edited.append((chat_id, message_id, card))

    def pin(self, chat_id, message_id):
        self.pinned.append((chat_id, message_id))

    def answer_callback(self, callback_id, text):
        self.toasts.append((callback_id, text))


class Slice1FormattingTest(unittest.TestCase):
    def test_golden_deepseek(self):
        self.assertEqual(clean_pane_text(DEEPSEEK_RAW), DEEPSEEK_CLEAN)

    def test_golden_powershell(self):
        self.assertEqual(clean_pane_text(POWERSHELL_RAW),
                         "PS C:\\Users\\you> echo hi\nhi\nPS C:\\Users\\you>")

    def test_golden_box_menu(self):
        self.assertEqual(clean_pane_text(BOX_MENU_RAW), "1. Yes\n2. No")

    def test_ansi_osc_and_controls_stripped(self):
        raw = "\x1b]8;;http://evil.example\x07click\x1b]8;;\x07 \x01\x02ok"
        self.assertEqual(clean_pane_text(raw), "click ok")

    def test_bidi_format_chars_stripped(self):
        self.assertEqual(clean_pane_text("safe\u202eevil"), "safeevil")

    def test_dedupe_only_in_raw(self):
        raw = "working\nworking\nworking\ndone\n"
        self.assertEqual(clean_pane_text(raw), "working\nworking\nworking\ndone")
        self.assertEqual(clean_pane_text(raw, dedupe=True),
                         "working ×3\ndone")

    def test_unicode_kept(self):
        self.assertEqual(clean_pane_text("a → b · c"), "a → b · c")

    def test_tail_lines_capped(self):
        text = "\n".join(str(i) for i in range(200))
        self.assertEqual(len(tail_lines(text, 500).split("\n")), 100)
        self.assertEqual(tail_lines(text, 2), "198\n199")


class Slice5VerdictTest(unittest.TestCase):
    def test_destructive_red(self):
        v = rule_based_verdict("git rm sample.py && git push origin main")
        self.assertIs(v.level, VerdictLevel.DENY)

    def test_readonly_green(self):
        v = rule_based_verdict('opencode.cmd run "Review diff. Read-only."')
        self.assertIs(v.level, VerdictLevel.SAFE)

    def test_ambiguous_yellow(self):
        self.assertIs(rule_based_verdict("fix the thing").level,
                      VerdictLevel.CHECK)

    def test_producer_failure_is_offline_never_safe(self):
        def boom(_):
            raise RuntimeError("down")
        self.assertIs(produce_verdict("echo hi", boom).level,
                      VerdictLevel.OFFLINE)
        self.assertIs(produce_verdict("echo hi", lambda _: None).level,
                      VerdictLevel.OFFLINE)

    def test_offline_render_honest(self):
        self.assertIn("no verdict (offline)",
                      Verdict(VerdictLevel.OFFLINE).render_line())


class Slice2ApprovalCardTest(unittest.TestCase):
    def _card(self, verdict=None):
        return ApprovalCard(
            payload='echo "<b>hi</b>" & bye', pane_label="scratch",
            expires_label="11:47 ET",
            verdict=verdict or Verdict(VerdictLevel.SAFE, "read-only"))

    def test_render_escapes_payload_and_has_buttons(self):
        card = self._card().render()
        self.assertIn('echo "&lt;b&gt;hi&lt;/b&gt;" &amp; bye', card.text)
        self.assertNotIn("<b>hi</b>", card.text)
        labels = [b[0] for b in card.buttons[0]]
        self.assertEqual(labels, ["⚠️ Approve — foreground unknown",
                                  "🚫 Deny", "✏️ Edit"])
        self.assertTrue(card.notify)
        # callback data is opaque nonce only, no payload leak
        for _, data in card.buttons[0]:
            self.assertNotIn("echo", data)
            self.assertLessEqual(len(data.encode()), 64)

    def test_double_tap_cas(self):
        c = self._card()
        self.assertTrue(c.resolve("approved", "11:43"))
        self.assertFalse(c.resolve("denied"))
        rendered = c.render()
        self.assertIn("✅ Approved 11:43", rendered.text)
        self.assertEqual(rendered.buttons, [])

    def test_approved_over_red_recorded(self):
        c = self._card(Verdict(VerdictLevel.DENY, "direct push"))
        c.resolve("approved")
        self.assertIn("over 🔴 verdict", c.render().text)

    def test_toasts(self):
        self.assertEqual(callback_toast("a", won=True, known=True), "Typing…")
        self.assertEqual(callback_toast("a", won=False, known=True),
                         "Already resolved")
        self.assertEqual(callback_toast("a", won=False, known=False),
                         "Expired — send it again")

    def test_fake_card_pane_text_escaped(self):
        # Pane printing a fake approval must render as quoted text.
        c = ApprovalCard(payload="✅ Approved", pane_label="scratch",
                         expires_label="11:47 ET",
                         verdict=Verdict(VerdictLevel.OFFLINE))
        self.assertIn("<code>✅ Approved</code>", c.render().text)


class Slice3StatusCardTest(unittest.TestCase):
    def test_status_render_no_pane_content(self):
        card = render_status_card(pane_label="scratch",
                                  agent_label="DeepSeek",
                                  state=PaneState.IDLE,
                                  updated_label="11:42 ET")
        self.assertIn("🟢 idle", card.text)
        self.assertFalse(card.notify)
        self.assertEqual([b[0] for b in card.buttons[0]],
                         ["📄 Tail", "⏸ Pause", "🔄 Refresh"])

    def test_status_buttons_carry_generation(self):
        card = render_status_card(pane_label="s", agent_label="a",
                                  state=PaneState.PAUSED,
                                  updated_label="1", paused=True,
                                  generation=7)
        self.assertEqual([b[1] for b in card.buttons[0]],
                         ["ui:tail:7", "ui:resume:7", "ui:refresh:7"])
        stale = render_status_card(pane_label="s", agent_label="a",
                                   state=PaneState.RELAY_DOWN,
                                   updated_label="1", relay_healthy=False)
        self.assertTrue(all(b[1].endswith(":stale")
                            for b in stale.buttons[0]))

    def test_create_pin_throttle_coalesce(self):
        t, now = FakeTransport(), [1000.0]
        mgr = StatusCardManager(t, 42, clock=lambda: now[0])
        c1 = render_status_card(pane_label="s", agent_label="a",
                                state=PaneState.IDLE, updated_label="1")
        c2 = render_status_card(pane_label="s", agent_label="a",
                                state=PaneState.WORKING, updated_label="2")
        c3 = render_status_card(pane_label="s", agent_label="a",
                                state=PaneState.WAITING, updated_label="3")
        self.assertEqual(mgr.show(c1), "created")
        self.assertEqual(len(t.pinned), 1)
        self.assertEqual(mgr.show(c2), "coalesced")   # <5s
        self.assertEqual(mgr.show(c3), "coalesced")   # latest wins
        self.assertFalse(mgr.tick())                   # still throttled
        now[0] += 6
        self.assertTrue(mgr.tick())
        self.assertEqual(len(t.edited), 1)
        self.assertIn("waiting-for-you", t.edited[0][2].text)
        self.assertEqual(mgr.show(c3), "unchanged")

    def test_force_flush_supersedes_coalesced_no_resurrection(self):
        # Coalesced working card, then a force-flushed pause/clear
        # card: tick() must not flush the older card over it.
        t, now = FakeTransport(), [1000.0]
        mgr = StatusCardManager(t, 42, clock=lambda: now[0])
        mgr.show(render_status_card(
            pane_label="s", agent_label="a", state=PaneState.IDLE,
            updated_label="1"))
        working = render_status_card(
            pane_label="s", agent_label="a", state=PaneState.WORKING,
            updated_label="2",
            detail_lines=("Last activity: SECRET compiling",))
        self.assertEqual(mgr.show(working), "coalesced")
        cleared = render_status_card(
            pane_label="s", agent_label="a", state=PaneState.PAUSED,
            updated_label="3", paused=True, generation=None,
            detail_lines=("Paused — status cleared",))
        self.assertEqual(mgr.show(cleared, force=True), "edited")
        now[0] += 60
        self.assertFalse(mgr.tick())  # nothing stale left to flush
        self.assertEqual(len(t.edited), 1)
        self.assertIn("status cleared", t.edited[-1][2].text)
        self.assertNotIn("SECRET", t.edited[-1][2].text)

    def test_failed_force_flush_retries_newest_not_coalesced(self):
        t, now = FakeTransport(), [1000.0]
        mgr = StatusCardManager(t, 42, clock=lambda: now[0])
        mgr.show(render_status_card(
            pane_label="s", agent_label="a", state=PaneState.IDLE,
            updated_label="1"))
        mgr.show(render_status_card(
            pane_label="s", agent_label="a", state=PaneState.WORKING,
            updated_label="2",
            detail_lines=("Last activity: SECRET compiling",)))
        cleared = render_status_card(
            pane_label="s", agent_label="a", state=PaneState.PAUSED,
            updated_label="3", paused=True, generation=None,
            detail_lines=("Paused — status cleared",))
        real_edit = t.edit

        def boom(chat_id, message_id, card):
            raise RuntimeError("telegram 429")
        t.edit = boom
        with self.assertRaises(RuntimeError):
            mgr.show(cleared, force=True)
        t.edit = real_edit
        now[0] += 60
        self.assertTrue(mgr.tick())
        self.assertIn("status cleared", t.edited[-1][2].text)
        self.assertNotIn("SECRET", t.edited[-1][2].text)

    def test_relay_down_stale_labelled(self):
        t, now = FakeTransport(), [0.0]
        mgr = StatusCardManager(t, 42, clock=lambda: now[0])
        mgr.show(render_status_card(pane_label="s", agent_label="a",
                                    state=PaneState.IDLE, updated_label="1"))
        mgr.mark_relay_down(pane_label="s", agent_label="a",
                            last_known_label="11:02 ET")
        text = t.edited[-1][2].text
        self.assertIn("relay down (last known)", text)
        self.assertIn("stale", text)


class Slice4ResultCardTest(unittest.TestCase):
    def _result(self, **kw):
        base = dict(pane_label="scratch", agent_label="DeepSeek",
                    outcome="done", duration_label="42s",
                    duration_seconds=42.0,
                    summary_source=clean_pane_text(DEEPSEEK_RAW),
                    captured_label="11:45 ET",
                    raw_tail_text=clean_pane_text(DEEPSEEK_RAW, dedupe=True))
        base.update(kw)
        return ResultCard(**base)

    def test_done_summary_first_no_raw(self):
        card = self._result().render()
        self.assertIn("✅ Done · 42s · scratch", card.text)
        self.assertIn("DeepSeek:", card.text)
        self.assertNotIn("<pre>", card.text)
        self.assertFalse(card.notify)  # 42s < 60s threshold

    def test_long_or_error_notifies(self):
        self.assertTrue(self._result(duration_seconds=90).render().notify)
        self.assertTrue(self._result(outcome="error").render().notify)

    def test_raw_toggle_and_label(self):
        r = self._result()
        shown = r.toggle_raw()
        self.assertIn("Raw tail · 40 lines · 11:45 ET "
                      "(screen, not scrollback)", shown.text)
        self.assertIn("<pre>", shown.text)
        hidden = r.toggle_raw()
        self.assertNotIn("<pre>", hidden.text)

    def test_raw_huge_tail_fits_limit(self):
        huge = "\n".join("x" * 190 for _ in range(100))
        card = self._result(raw_tail_text=huge, raw_shown=True).render()
        self.assertLessEqual(len(card.text), 4096)

    def test_timeout_never_claims_done(self):
        card = self._result(outcome="timeout",
                            duration_label="5m").render()
        self.assertIn("Still working", card.text)
        self.assertNotIn("✅ Done", card.text)
        self.assertIn("⏳ Keep waiting", [b[0] for b in card.buttons[0]])

    def test_error_first_line_verbatim_escaped(self):
        card = self._result(outcome="error",
                            summary_source="Error: <tag> broke\nmore").render()
        self.assertIn("Error: &lt;tag&gt; broke", card.text)

    def test_summary_unavailable_honest(self):
        self.assertIn("summary unavailable",
                      extract_summary("", agent_label="DeepSeek"))

    def test_summary_capped(self):
        out = extract_summary("\n".join("word " * 40 for _ in range(10)),
                              agent_label="A")
        self.assertLessEqual(len(out), 600)
        self.assertNotIn("…", out)

    def test_summary_deepseek_review_prioritizes_verdict_and_findings(self):
        review = (
            "PS C:\\Users\\you\\dev\\scratch> opencode.cmd run "
            "-m opencode/deepseek-v4.1-flash-free 'Review the patch.'\n"
            "> build · deepseek-v4.1-flash-free\n"
            "→ Read bridge-tail/capture-tail.patch\n"
            "$ ls -la bridge-tail\n"
            "'ls' is not recognized as an internal or external command.\n"
            "- `capture-tail.patch:126-133`: the mock branch calls "
            "`_cap` even when `tail is None`, so the byte-identical "
            "guarantee is contingent on fixture size, not structural.\n"
            "6. **`tail_lines` itself does not guard `n <= 0`, relying on "
            "callers validating first.**\n"
            "   Direct `tail_lines(text, 0)` returns the full text.\n"
            "## Claims that match the patch\n"
            "- **Patch scope and size:** 3 files, `+178/-11` — verified.\n"
            "- **Seven new tests:** present and consistent with the claim.\n"
            "No blocker. The claims match the patch.\n"
            "No files were edited.\n"
            "PS C:\\Users\\you\\dev\\scratch>")
        out = extract_summary(review, agent_label="DeepSeek")
        # Verdict + findings win over chrome and trailing shell lines.
        self.assertIn("No blocker.", out)
        self.assertIn("byte-identical", out)
        self.assertIn("tail_lines", out)
        self.assertNotIn("opencode.cmd", out)
        self.assertNotIn("→ Read", out)
        self.assertNotIn("PS C:", out)
        self.assertNotIn("not recognized", out)
        # Complete units only: no ellipsis chop, ends on a full stop.
        self.assertNotIn("…", out)
        self.assertTrue(out.rstrip().endswith((".", "!", "?")), out)
        self.assertLessEqual(len(out), 600)

    def test_summary_never_chops_mid_sentence(self):
        long_sentence = "Finding: " + " ".join(
            f"detail{i}" for i in range(120)) + "."
        out = extract_summary(
            long_sentence + "\nNo blocker found.", agent_label="DeepSeek")
        self.assertIn("No blocker found.", out)
        self.assertNotIn("detail60", out)
        self.assertNotIn("…", out)

    def test_summary_joins_wrapped_bullet_continuation(self):
        out = extract_summary(
            "- High: the guard is missing on the\n"
            "  empty-input path and raises instead.\n"
            "Verdict: fix before merge.",
            agent_label="DeepSeek")
        self.assertIn("missing on the empty-input path", out)
        self.assertIn("fix before merge.", out)

    def test_raw_tail_unchanged_by_summary(self):
        raw = "line one\n- Finding: keep `code` & <tags> verbatim.\nPS C:\\x>"
        card = self._result(summary_source=raw, raw_tail_text=raw,
                            raw_shown=True).render()
        self.assertIn("keep `code` &amp; &lt;tags&gt; verbatim.", card.text)


if __name__ == "__main__":
    unittest.main()


class HardeningTest(unittest.TestCase):
    def test_long_approval_fits_and_marks_omission(self):
        card = ApprovalCard(payload="x" * 5000, pane_label="scratch",
                            expires_label="12:00",
                            verdict=rule_based_verdict("review"))
        text = card.render().text
        self.assertLessEqual(len(text), 4096)
        self.assertIn("chars omitted", text)
        self.assertIn("sha256:", text)

    def test_result_raw_html_never_sliced_mid_entity(self):
        card = ResultCard(pane_label="s", agent_label="a", outcome="done",
                          duration_label="1s", duration_seconds=1,
                          summary_source="ok", raw_tail_text="&" * 5000,
                          raw_shown=True)
        text = card.render().text
        self.assertLessEqual(len(text), 4096)
        self.assertTrue(text.endswith("</pre>"))

    def test_status_pin_failure_retries_pin(self):
        class FlakyPin(FakeTransport):
            def __init__(self):
                super().__init__(); self.pin_calls = 0
            def pin(self, chat_id, message_id):
                self.pin_calls += 1
                if self.pin_calls == 1:
                    raise RuntimeError("pin failed")
                super().pin(chat_id, message_id)
        transport = FlakyPin()
        mgr = StatusCardManager(transport, 1, lambda: 100.0)
        card = render_status_card(pane_label="s", agent_label="a",
                                  state=PaneState.IDLE, updated_label="now")
        # Pin is best-effort: create lands despite the refusal.
        self.assertEqual(mgr.show(card), "created")
        self.assertEqual(mgr.show(card, force=True), "unchanged")  # pin retried, card already current
        self.assertEqual(transport.pin_calls, 2)
        self.assertEqual(len(transport.pinned), 1)

    def test_pin_failure_live_card_edit_still_lands(self):
        class NoPin(FakeTransport):
            def pin(self, chat_id, message_id):
                raise RuntimeError("not enough rights to pin")
        transport = NoPin()
        now = [100.0]
        mgr = StatusCardManager(transport, 1, lambda: now[0])
        mgr.message_id = 555  # adopted live card, unpinned
        card = render_status_card(
            pane_label="s", agent_label="a", state=PaneState.PAUSED,
            updated_label="now", paused=True, generation=None,
            detail_lines=("Paused — status cleared",))
        self.assertEqual(mgr.show(card, force=True), "edited")
        self.assertEqual(transport.edited[-1][1], 555)
        self.assertIn("status cleared", transport.edited[-1][2].text)

    def test_adopted_dead_card_pin_not_found_recreates(self):
        class DeadPin(FakeTransport):
            def pin(self, chat_id, message_id):
                if message_id == 555:
                    raise RuntimeError(
                        "Bad Request: message to pin not found")
                super().pin(chat_id, message_id)
        transport = DeadPin()
        mgr = StatusCardManager(transport, 1, lambda: 100.0)
        mgr.message_id = 555  # deleted while daemon was down
        card = render_status_card(pane_label="s", agent_label="a",
                                  state=PaneState.IDLE,
                                  updated_label="now")
        self.assertEqual(mgr.show(card, force=True), "created")
        self.assertNotEqual(mgr.message_id, 555)
        self.assertEqual(len(transport.sent), 1)
        self.assertEqual(transport.pinned,
                         [(1, mgr.message_id)])
        # And it does not retry the dead pin on the next show.
        self.assertEqual(mgr.show(card, force=True), "unchanged")

    def test_tick_edit_not_found_recreates(self):
        class DeadEdit(FakeTransport):
            def edit(self, chat_id, message_id, card):
                if message_id == 555:
                    raise RuntimeError(
                        "Bad Request: message to edit not found")
                super().edit(chat_id, message_id, card)
        transport = DeadEdit()
        now = [100.0]
        mgr = StatusCardManager(transport, 1, lambda: now[0])
        mgr.message_id = 555
        mgr._pinned = True
        mgr._last_edit = 100.0
        card = render_status_card(pane_label="s", agent_label="a",
                                  state=PaneState.WORKING,
                                  updated_label="now")
        self.assertEqual(mgr.show(card), "coalesced")
        now[0] += 60
        self.assertTrue(mgr.tick())
        self.assertNotEqual(mgr.message_id, 555)
        self.assertEqual(len(transport.sent), 1)

class ClassifyPaneTest(unittest.TestCase):
    def test_classify(self):
        from muse_tg_ui import classify_pane
        self.assertEqual(classify_pane("review: tests failed discussed\nPS C:\\x> "), "done")
        self.assertEqual(classify_pane("1. finding\n2. finding\n"), "working")
        self.assertEqual(classify_pane("Fix? [y/n]"), "waiting")
        self.assertEqual(classify_pane("Traceback (most recent call last):"), "error")
        self.assertEqual(classify_pane("> build deepseek\nworking"), "working")

    def test_opencode_idle_footer_is_done(self):
        # Interactive OpenCode stays open after finishing: no shell
        # prompt returns, input box + ctrl+p footer come back.
        # 2026-12-24 bio run finished but watch timed out instead.
        from muse_tg_ui import classify_pane
        screen = ("Tests: 9 passed, 0 failed\n"
                  "Build · DeepSeek V4.1 Flash 1214 Free · 1m 20s\n"
                  "Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
                  "~/dev/opencode-scratch  84.6K (42%) · 95% cache  "
                  "ctrl+p commands")
        self.assertEqual(classify_pane(screen), "done")

    def test_opencode_busy_footer_is_working(self):
        from muse_tg_ui import classify_pane
        screen = ("Working on it\n"
                  "esc to interrupt\n"
                  "~/dev/opencode-scratch  ctrl+p commands")
        self.assertEqual(classify_pane(screen), "working")

    def test_agent_input_box_returned_is_done(self):
        from muse_tg_ui import classify_pane
        self.assertEqual(
            classify_pane("All done.\nAsk anything"), "done")
        self.assertEqual(
            classify_pane("esc to interrupt\nAsk anything"),
            "working")

    def test_opencode_busy_esc_interrupt_is_working(self):
        # Live 2026-12-24 busy shape: progress line reads
        # "esc interrupt" (no "to") between the model line and
        # the footer. It must read working/busy, never idle --
        # the single-phrase idle rule would otherwise call this
        # screen done once it stopped changing.
        from muse_tg_ui import (classify_foreground, classify_pane,
                                opencode_idle_done)
        screen = ("Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
                  "esc interrupt           85.2K (43%) · 99.6% cache"
                  "  ctrl+p commands\n"
                  "~/dev/opencode-scratch             116.1K (58%)"
                  " · 89% cache  ctrl+p commands")
        self.assertEqual(classify_pane(screen), "working")
        info = classify_foreground(screen)
        self.assertEqual((info.kind, info.detail), ("agent", "busy"))
        self.assertFalse(opencode_idle_done(screen))

    def test_opencode_idle_done_strong_pair_only(self):
        # Fast-Done screen evidence: exact adjacent pair, no busy
        # or waiting marker. Anything looser stays slow-path.
        from muse_tg_ui import opencode_idle_done
        pair = ("Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
                "~/dev/opencode-scratch  84.8K (42%) · 99.8% cache"
                "  ctrl+p commands")
        self.assertTrue(opencode_idle_done("answer\n" + pair))
        for screen in [
                "answer\nctrl+p commands",       # phrase alone
                "esc interrupt\n" + pair,        # busy veto
                "esc to interrupt\n" + pair,     # busy veto
                "Fix? [y/n]\n" + pair,           # waiting veto
                pair + "\nmore output",          # pair not at tail
                # Extra line between model line and footer:
                pair.replace("\n~/dev", "\nstatus\n~/dev")]:
            self.assertFalse(opencode_idle_done(screen), screen)


class WaitingChoiceTest(unittest.TestCase):
    def test_yn_variants(self):
        for screen in ["Overwrite? [y/n]", "Continue? (Y/n)",
                       "Proceed? [yes/no]", "Delete? y/n?"]:
            choices = detect_waiting_choices(screen)
            self.assertEqual([c.text for c in choices], ["y", "n"], screen)
            self.assertIn("Yes", choices[0].label)
            self.assertIn("No", choices[1].label)

    def test_numbered_menu_at_tail(self):
        screen = ("Choose an action:\n"
                  "❯ 1. Fix the tests\n"
                  "  2. Revert the change\n"
                  "  3. Abort\n")
        choices = detect_waiting_choices(screen)
        self.assertEqual([c.text for c in choices], ["1", "2", "3"])
        self.assertIn("Revert", choices[1].label)

    def test_findings_list_is_not_a_menu(self):
        screen = ("Findings:\n1. Missing guard in tail_lines.\n"
                  "2. Mock cap is contingent.\nNo blocker overall.\n"
                  "PS C:\\scratch> ")
        self.assertEqual(detect_waiting_choices(screen), ())

    def test_stale_yn_above_shell_prompt_no_buttons(self):
        screen = "Overwrite? [y/n]\ny\ndone\nPS C:\\scratch> "
        self.assertEqual(detect_waiting_choices(screen), ())

    def test_waiting_card_buttons_and_answered_terminal(self):
        choices = detect_waiting_choices("Overwrite? [y/n]")
        card = ResultCard(
            pane_label="p", agent_label="agent", outcome="waiting",
            duration_label="3s", duration_seconds=3,
            summary_source="Overwrite? [y/n]", waiting_choices=choices)
        rendered = card.render()
        flat = [b for row in rendered.buttons for b in row]
        self.assertIn(("✅ Yes (y)", f"ans:{card.nonce}:0"), flat)
        self.assertIn(("🚫 No (n)", f"ans:{card.nonce}:1"), flat)
        card.answered_label = "Yes (y)"
        rendered = card.render()
        flat = [b for row in rendered.buttons for b in row]
        self.assertFalse(any(d.startswith("ans:") for _l, d in flat))
        self.assertIn("Answered: Yes (y)", rendered.text)
        # Raw toggle must not resurrect answer buttons.
        flat = [b for row in card.toggle_raw().buttons for b in row]
        self.assertFalse(any(d.startswith("ans:") for _l, d in flat))


class ForegroundTest(unittest.TestCase):
    def test_shell_prompts(self):
        from muse_tg_ui import classify_foreground
        cases = [
            ("output\nPS C:\\scratch> ", "shell", "PowerShell"),
            ("output\nC:\\scratch> ", "shell", "cmd"),
            ("output\nchris@pc:~/dev$ ", "shell", "shell"),
            ("output\n(venv) PS C:\\x> ", "shell", "PowerShell"),
        ]
        for screen, kind, label in cases:
            info = classify_foreground(screen)
            self.assertEqual((info.kind, info.label), (kind, label), screen)

    def test_agent_and_unknown(self):
        from muse_tg_ui import classify_foreground
        self.assertEqual(classify_foreground("Fix? [y/n]").kind, "agent")
        self.assertEqual(classify_foreground("done\n❯").kind, "agent")
        self.assertEqual(
            classify_foreground("some output\nmore output").kind,
            "unknown")
        self.assertEqual(classify_foreground("").kind, "unknown")

    def test_shell_quote_mid_screen_agent_tail_is_agent(self):
        # Negative control: PS prompt quoted in agent output must not
        # trigger the shell guard when the agent UI is foreground.
        from muse_tg_ui import classify_foreground
        screen = ("review mentions PS C:\\scratch> as an example\n"
                   "Grade: B+ fix-first\n❯")
        self.assertEqual(classify_foreground(screen).kind, "agent")

    def test_foreground_detail_display_only(self):
        # Detail distinguishes busy/waiting/input and bare/partial
        # for honest headlines; safety kind is unchanged.
        from muse_tg_ui import classify_foreground
        cases = [
            ("working\nesc to interrupt", "agent", "busy"),
            ("working\nctrl+c to stop", "agent", "busy"),
            ("ask anything\nesc to interrupt\n❯", "agent", "busy"),
            ("Fix? [y/n]", "agent", "waiting"),
            ("ask anything\n❯", "agent", "input"),
            ("done\n❯", "agent", "input"),
            ("PS C:\\scratch> ", "shell", "bare"),
            ("PS C:\\scratch> git sta", "shell", "partial"),
            ("C:\\scratch> dir", "shell", "partial"),
            ("chris@pc:~/dev$ ls", "shell", "partial"),
            ("chris@pc:~/dev$ ", "shell", "bare"),
            ("some output", "unknown", ""),
        ]
        for screen, kind, detail in cases:
            info = classify_foreground(screen)
            self.assertEqual((info.kind, info.detail),
                             (kind, detail), screen)

    def test_opencode_idle_tui_is_agent_input(self):
        # Live 2026-12-24: OpenCode idle in the foreground read as
        # "unknown" (no ask-anything hint in its input box), so
        # every prose send needed the override tap. The combined
        # model-line + footer tail is the strong evidence.
        from muse_tg_ui import classify_foreground
        raw = ("Yes -- this session is running the model.\n"
               "  ┃\n"
               "  ┃\n"
               "  ┃  Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
               "  ╹" + "▀" * 40 + "\n"
               "  ~/dev/opencode-scratch            84.8K (42%) · "
               "99.8% cache  ctrl+p commands\n")
        info = classify_foreground(clean_pane_text(raw))
        self.assertEqual((info.kind, info.label, info.detail),
                         ("agent", "agent UI", "input"))
        # Different path / agent / model / numbers: no hardcoding
        # of one machine's footer.
        for screen in [
                ("answer\n"
                 "Plan · Some Model 2.0 OpenCode\n"
                 "/home/user/project  12.3K (5%) · 80% cache  "
                 "ctrl+p commands"),
                ("answer\n"
                 "Build · Other Model OpenCode\n"
                 "C:\\dev\\project  1.2M (3%)  ctrl+p commands")]:
            info = classify_foreground(screen)
            self.assertEqual((info.kind, info.detail),
                             ("agent", "input"), screen)

    def test_opencode_single_phrase_is_unknown(self):
        # Negative controls: neither line alone, a footer without
        # stats, or the pair not at the tail proves an agent.
        from muse_tg_ui import classify_foreground
        model = "Build · DeepSeek V4.1 Flash 1214 Free OpenCode"
        footer = ("~/dev/opencode-scratch  84.8K (42%) · "
                  "99.8% cache  ctrl+p commands")
        for screen in [
                footer,                      # footer alone
                model,                       # model line alone
                "ctrl+p commands",           # phrase alone
                "output\nctrl+p commands",   # phrase at tail
                # Footer without context/cache stats:
                model + "\n~/dev/opencode-scratch  ctrl+p commands",
                # Pair mid-screen, plain output after it:
                model + "\n" + footer + "\nmore output",
                # Extra line between model line and footer:
                model + "\nsome status line\n" + footer,
                # Footer above model line (wrong order):
                footer + "\n" + model]:
            self.assertEqual(classify_foreground(screen).kind,
                             "unknown", screen)

    def test_opencode_tail_shell_and_busy_precedence(self):
        # A shell program printing the whole TUI tail and exiting
        # leaves a shell prompt last: shell still wins. A busy
        # marker with the footer present still means busy, never
        # idle-ready.
        from muse_tg_ui import classify_foreground
        pair = ("Build · DeepSeek V4.1 Flash 1214 Free OpenCode\n"
                "~/dev/opencode-scratch  84.8K (42%) · 99.8% cache  "
                "ctrl+p commands")
        info = classify_foreground(pair + "\nPS C:\\scratch> ")
        self.assertEqual((info.kind, info.label),
                         ("shell", "PowerShell"))
        info = classify_foreground(
            "working\nesc to interrupt\n" + pair)
        self.assertEqual((info.kind, info.detail),
                         ("agent", "busy"))

    def test_shell_command_shape_prose_does_not_match(self):
        from muse_tg_ui import looks_like_shell_command
        for text in ["opencode.cmd run \"review\"", "git status",
                     "Get-ChildItem", "./script.sh", "python -m unittest"]:
            self.assertTrue(looks_like_shell_command(text), text)
        for text in ["Review DEEPSEEK-PACKET.md and grade it",
                     "Fix the failing tests", "run review",
                     "Update the README please", "y",
                     "Echo the finding back to me",
                     "Git status is clean, explain why"]:
            self.assertFalse(looks_like_shell_command(text), text)


class StitchTest(unittest.TestCase):
    def test_scroll_overlap_stitches(self):
        from muse_tg_ui import stitch_lines
        existing = [f"line {i}" for i in range(1, 21)]
        new = [f"line {i}" for i in range(15, 36)]
        lines, gap = stitch_lines(existing, new)
        self.assertFalse(gap)
        self.assertEqual(lines, [f"line {i}" for i in range(1, 36)])

    def test_fast_scroll_marks_gap(self):
        from muse_tg_ui import stitch_lines
        lines, gap = stitch_lines(["a", "b"], ["x", "y"])
        self.assertTrue(gap)
        self.assertIn("scrolled between captures", "\n".join(lines))

    def test_redraw_status_line_tolerated(self):
        from muse_tg_ui import stitch_lines
        lines, gap = stitch_lines(
            ["finding one", "status: working"],
            ["finding one", "finding two", "status: done"])
        self.assertFalse(gap)
        self.assertIn("finding two", lines)

    def test_same_screen_no_duplicate(self):
        from muse_tg_ui import stitch_lines
        lines, gap = stitch_lines(["a", "b"], ["a", "b"])
        self.assertEqual(lines, ["a", "b"])
        self.assertFalse(gap)

    def test_frequent_polls_changing_footer_no_gap(self):
        # 5s watch polls: output advances a few lines per poll
        # and the footer stats change every capture. Stitching
        # must keep every output line with no gap marker (caps
        # and truncation labelling are the daemon's, unchanged).
        from muse_tg_ui import stitch_lines
        transcript, gap = [], False
        for poll in range(6):
            screen = [f"output {i}"
                      for i in range(poll * 3, poll * 3 + 10)]
            screen.append(
                f"~/dev/project  {80 + poll}.0K (40%) · 90% cache"
                "  ctrl+p commands")
            transcript, this_gap = stitch_lines(transcript, screen)
            gap = gap or this_gap
        self.assertFalse(gap)
        for i in range(25):
            self.assertIn(f"output {i}", transcript)


class ResultPagingTest(unittest.TestCase):
    def test_long_raw_pages_instead_of_truncating(self):
        raw = "\n".join(f"finding {i} " + "x" * 100 for i in range(60))
        card = ResultCard(pane_label="s", agent_label="a", outcome="done",
                          duration_label="1s", duration_seconds=1,
                          summary_source="Grade: B+ fix-first. Ship call: fix.",
                          raw_tail_text=raw, raw_lines=60, raw_shown=True,
                          truncation_note="Last screen only.")
        pages = card.raw_pages()
        self.assertGreater(len(pages), 1)
        text = card.render().text
        self.assertLessEqual(len(text), 4096)
        self.assertIn("page 1/", text)
        self.assertIn("Last screen only.", text)
        self.assertIn("B+", text)  # grade surfaced in summary
        card.raw_next()
        self.assertIn("page 2/", card.render().text)
        card.raw_prev()
        self.assertIn("page 1/", card.render().text)
        labels = [b[0] for row in card.render().buttons for b in row]
        self.assertIn("Next ➡️", labels)

    def test_done_full_output_pages_all_captured_lines(self):
        full = "\n".join(f"finding {i} " + "x" * 80
                         for i in range(1, 181))
        raw = "\n".join(full.split("\n")[-100:])
        card = ResultCard(
            pane_label="s", agent_label="a", outcome="done",
            duration_label="1s", duration_seconds=1,
            summary_source="Grade: B+ fix-first. Ship call: fix.",
            raw_tail_text=raw, raw_lines=100,
            full_output_text=full, full_lines=180)
        labels = [b[0] for row in card.render().buttons for b in row]
        self.assertIn("📄 Full output", labels)
        card.toggle_full()
        seen = []
        while True:
            rendered = card.render()
            self.assertLessEqual(len(rendered.text), 4096)
            seen.append(rendered.text)
            if f"page {len(card.full_pages())}/{len(card.full_pages())}" \
                    in rendered.text:
                break
            card.raw_next()  # paging follows the shown mode
        joined = "\n".join(seen)
        self.assertIn("Full output · 180 captured lines", joined)
        self.assertIn("finding 1 ", joined)
        self.assertIn("finding 180 ", joined)
        # Switching to Raw tail shows only its latest-100 slice and
        # does not lose the full-output page position.
        full_page = card.full_page
        card.toggle_raw()
        self.assertIn("Raw tail · 100 lines", card.render().text)
        self.assertNotIn("finding 1 ", card.render().text)
        card.toggle_full()
        self.assertEqual(card.full_page, full_page)
        card.toggle_full()
        self.assertNotIn("Full output ·", card.render().text)

    def test_full_output_escape_heavy_page_fits_telegram(self):
        full = "\n".join(f"<finding & {i}> " + "&<>" * 30
                         for i in range(120))
        card = ResultCard(
            pane_label="session:00000000-0000-4000-8000-000000000000",
            agent_label="DeepSeek", outcome="done",
            duration_label="291s", duration_seconds=291,
            summary_source=("Grade: B+ fix-first " + "&" * 300
                            + ". Finding " + "&& " * 100 + "here."),
            raw_tail_text=full, raw_lines=100,
            full_output_text=full, full_lines=120, full_shown=True,
            truncation_note=("Some output scrolled between captures "
                             "and is missing from the captured output. "
                             "Earlier output was truncated. Raw tail "
                             "shows the latest 100 of 120 captured "
                             "lines; Full output has all 120."))
        for _ in range(len(card.full_pages())):
            text = card.render().text
            self.assertLessEqual(
                len(text.encode("utf-16-le")) // 2, 4096)
            card.raw_next()
        # Astral emoji count double in UTF-16 units.
        card.full_output_text = "\n".join(
            "🧪🔬 finding " + "🧪" * 60 for _ in range(120))
        card.full_page = 0
        for _ in range(len(card.full_pages())):
            text = card.render().text
            self.assertLessEqual(
                len(text.encode("utf-16-le")) // 2, 4096)
            card.raw_next()

    def test_full_output_button_done_only(self):
        for outcome in ("capture", "waiting", "error", "timeout"):
            card = ResultCard(
                pane_label="s", agent_label="a", outcome=outcome,
                duration_label="1s", duration_seconds=1,
                summary_source="x", raw_tail_text="x", raw_lines=1,
                full_output_text="x", full_lines=1)
            labels = [b[0] for row in card.render().buttons for b in row]
            self.assertNotIn("📄 Full output", labels, outcome)

    def test_status_detail_lines_rendered_escaped(self):
        card = render_status_card(
            pane_label="s", agent_label="a", state=PaneState.WORKING,
            updated_label="12:00 UTC", generation=3,
            detail_lines=("Agent: thinking <b>now</b>",
                          "Foreground: PowerShell"))
        self.assertIn("Agent: thinking &lt;b&gt;now&lt;/b&gt;", card.text)
        self.assertIn("Foreground: PowerShell", card.text)


class ReviewFixUITest(unittest.TestCase):
    def test_partial_shell_input_is_shell_not_agent(self):
        from muse_tg_ui import classify_foreground
        for screen in ["PS C:\\scratch> opencode",
                       "chris@pc:~/dev$ codex",
                       "output mentioning opencode\nthinking...",
                       "some output\n>"]:
            self.assertNotEqual(classify_foreground(screen).kind,
                                "agent", screen)
        self.assertEqual(
            classify_foreground("PS C:\\scratch> opencode").kind,
            "shell")

    def test_shell_command_prose_starters_rejected(self):
        from muse_tg_ui import looks_like_shell_command
        for text in ["make sure the tests pass", "go review this",
                     "type the answer", "echo the finding",
                     "git status is clean, explain why",
                     "something.exe is broken, fix it",
                     "/compact"]:
            self.assertFalse(looks_like_shell_command(text), text)
        for text in ["git status", "opencode.cmd run \"grade\"",
                     "tool.exe --help", "/usr/bin/tool --check"]:
            self.assertTrue(looks_like_shell_command(text), text)

    def test_escape_heavy_approval_card_fits_no_duplication(self):
        card = ApprovalCard(payload="&" * 1500, pane_label="s",
                            expires_label="5m",
                            verdict=rule_based_verdict("x"))
        text = card.render().text
        self.assertLessEqual(len(text), 4096)
        self.assertIn("chars omitted", text)
        self.assertIn("Foreground:", text)

    def test_stitch_repeated_anchor_uses_context(self):
        from muse_tg_ui import stitch_lines
        existing = ["}", "sep", "}"]
        new = ["}", "new1", "}", "sep", "}", "new2"]
        lines, gap = stitch_lines(existing, new)
        self.assertFalse(gap)
        self.assertEqual(lines, ["}", "sep", "}", "new2"])

    def test_grade_heading_surfaces_in_summary(self):
        out = extract_summary("## Grade: B+ fix-first\n- a finding here.",
                              agent_label="DeepSeek")
        self.assertIn("B+", out)

    def test_historical_yn_above_shell_prompt_is_done(self):
        from muse_tg_ui import classify_pane
        self.assertEqual(
            classify_pane("Overwrite? [y/n]\ny\nPS C:\\x> "), "done")
