"""muse-tg Telegram UI layer (local-only, spec 2026-12-22).

Presentation/lifecycle only: translates terminal state into three card
types (Status / Approval / Result). It never types, never sees the bot
token, and never decides approval validity -- the daemon's existing
nonce+hash+pane+generation+expiry binding stays authoritative. The
supervisor verdict rendered here is display-only.

Transport is injected (send/edit/pin/answer_callback) so every slice is
testable offline with a fake. HTML parse mode + escaping: pane content
is untrusted and must never inject formatting, links, or mentions.
"""
from __future__ import annotations

import hashlib
import html
import threading
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional, Protocol

TELEGRAM_LIMIT = 4096
RAW_TAIL_DEFAULT = 40
RAW_TAIL_MAX = 100
SUMMARY_MAX_CHARS = 560
STATUS_EDIT_MIN_INTERVAL = 5.0
RESULT_NOTIFY_SECONDS = 60.0

# ---------------------------------------------------------------------------
# Slice 1: formatting pipeline (terminal -> chat)
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"          # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC
    r"|\x1b[()][0-9A-B]"                   # charset selects
    r"|\x1b[@-Z\\-_]"                      # other Fe escapes
)
# Box-drawing, block elements, braille spinner frames.
_BOX_RE = re.compile(r"[─-╿▀-▟⠀-⣿]")
_SPINNER_CHARS = set("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏|/-\\")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_pane_text(text: str, *, dedupe: bool = False) -> str:
    """Strip ANSI/box/spinner/control noise; collapse blanks.

    Lines that become empty after stripping are dropped. Consecutive
    identical lines are de-duplicated (with xN) only when dedupe=True
    (raw view), never for summaries. Real unicode (arrows etc.) kept;
    format chars (Cf: bidi/zero-width) removed so pane output cannot
    visually spoof the owner.
    """
    text = _ANSI_RE.sub("", text.replace("\t", "    ").replace("\r\n", "\n"))
    text = text.replace("\r", "\n")
    out: list[str] = []
    blank_run = 0
    for raw_line in text.split("\n"):
        boxed = bool(_BOX_RE.search(raw_line))
        line = _BOX_RE.sub("", raw_line)
        if boxed:
            line = line.strip()  # frame padding, not code indentation
        line = "".join(c for c in line if unicodedata.category(c) != "Cf")
        line = _CONTROL_RE.sub("", line).rstrip()
        stripped = line.strip()
        if stripped and all(c in _SPINNER_CHARS for c in stripped):
            continue  # pure spinner frame
        if not stripped:
            blank_run += 1
            if blank_run <= 1 and out:
                out.append("")
            continue
        blank_run = 0
        out.append(line)
    while out and out[-1] == "":
        out.pop()
    while out and out[0] == "":
        out.pop(0)
    if dedupe:
        collapsed: list[str] = []
        for line in out:
            if collapsed and line and collapsed[-1].split(" ×")[0] == line:
                base = collapsed[-1].split(" ×")[0]
                m = re.search(r" ×(\d+)$", collapsed[-1])
                n = int(m.group(1)) + 1 if m else 2
                collapsed[-1] = f"{base} ×{n}"
            else:
                collapsed.append(line)
        out = collapsed
    return "\n".join(out)


def escape_html(text: str) -> str:
    """Escape untrusted text for Telegram HTML parse mode."""
    return html.escape(text, quote=False)


def utf16_len(text: str) -> int:
    """Telegram's 4096 limit counts UTF-16 code units, not chars."""
    return len(text.encode("utf-16-le")) // 2


def truncate_chars(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def tail_lines(text: str, n: int) -> str:
    """Client-side tail (until bridge capture --tail is deployed)."""
    n = max(1, min(int(n), RAW_TAIL_MAX))
    lines = text.split("\n")
    return "\n".join(lines[-n:])


# ---------------------------------------------------------------------------
# Slice 5 (producer used by slice 2): supervisor verdict, display-only
# ---------------------------------------------------------------------------

class VerdictLevel(Enum):
    SAFE = "🟢 Safe"
    CHECK = "🟡 Check"
    DENY = "🔴 Deny recommended"
    OFFLINE = "— no verdict (offline)"


@dataclass(frozen=True)
class Verdict:
    level: VerdictLevel
    why: str = ""

    def render_line(self) -> str:
        if self.level is VerdictLevel.OFFLINE:
            return "Supervisor: — no verdict (offline)"
        return f"Supervisor: {self.level.value} — {escape_html(self.why)}"


_DESTRUCTIVE_RE = re.compile(
    r"\b(rm|del|rmdir|git\s+push|git\s+reset\s+--hard|force[- ]push|"
    r"drop\s+table|truncate|mkfs|format\s+[a-z]:|shutdown|reboot|"
    r"kill\s+-9|chmod\s+-R|chown\s+-R|publish|deploy|release)\b",
    re.IGNORECASE)
_READONLY_RE = re.compile(
    r"\b(review|read[- ]only|do not edit|don't edit|explain|summari[sz]e|"
    r"list|show|status|diff|log|cat|ls|dir|echo|doctor|capture)\b",
    re.IGNORECASE)
_WRITE_RE = re.compile(
    r"\b(edit|write|fix|commit|apply|install|update|create|move|rename|"
    r"copy|mkdir|touch)\b", re.IGNORECASE)


def rule_based_verdict(text: str) -> Verdict:
    """Fallback verdict producer. Advisory only; never gates typing."""
    if _DESTRUCTIVE_RE.search(text):
        return Verdict(VerdictLevel.DENY,
                       "destructive or publishing action detected")
    if _READONLY_RE.search(text) and not _WRITE_RE.search(text):
        return Verdict(VerdictLevel.SAFE, "read-only request")
    return Verdict(VerdictLevel.CHECK, "verify scope before approving")


VerdictProducer = Callable[[str], Optional[Verdict]]


def produce_verdict(text: str,
                    producer: Optional[VerdictProducer] = None) -> Verdict:
    """Producer interface: Muse verdict today, rule-based fallback.
    A failing/absent producer renders honestly as offline, never safe."""
    if producer is None:
        return rule_based_verdict(text)
    try:
        verdict = producer(text)
    except Exception:
        return Verdict(VerdictLevel.OFFLINE)
    return verdict if isinstance(verdict, Verdict) else Verdict(
        VerdictLevel.OFFLINE)


# ---------------------------------------------------------------------------
# Slice 2: card renderers + approval lifecycle
# ---------------------------------------------------------------------------

Button = tuple[str, str]  # (label, callback_data)
ButtonRows = list[list[Button]]


@dataclass(frozen=True)
class Card:
    text: str  # HTML parse mode
    buttons: ButtonRows = field(default_factory=list)
    notify: bool = False


class PaneState(Enum):
    IDLE = "🟢 idle"
    WORKING = "🟡 working"
    WAITING = "🟠 waiting-for-you"
    ATTENTION = "🟠 needs attention"
    UNKNOWN = "⚪ unknown"
    ERROR = "🔴 error"
    PAUSED = "🔴 paused"
    RELAY_DOWN = "⚫ relay down (last known)"


def render_status_card(*, pane_label: str, agent_label: str,
                       state: PaneState, updated_label: str,
                       relay_healthy: bool = True,
                       paused: bool = False,
                       generation: Optional[int] = None,
                       detail_lines: tuple[str, ...] = ()) -> Card:
    """Header is labels only -- never pane content (preview leak).

    Buttons carry the state generation they were rendered for; the
    daemon refuses taps whose generation is stale, so an old status
    card cannot undo a later local pause or disclose a capture.
    generation=None renders deliberately stale (relay-down) buttons.
    detail_lines are the daemon's headline/evidence lines; the only
    pane-derived text allowed is the single truncated, sanitized
    last-activity line (owner chat only, memory-only, never
    persisted), escaped like every other line.
    """
    relay = "relay healthy" if relay_healthy else "relay down"
    text = (f"🦖 {escape_html(pane_label)} · {escape_html(agent_label)}\n"
            f"{state.value} · updated {escape_html(updated_label)}\n"
            f"Supervisor: watching · {relay}")
    for line in detail_lines:
        text += f"\n{escape_html(line)}"
    gen = "stale" if generation is None else str(generation)
    pause_btn: Button = ("▶️ Resume", f"ui:resume:{gen}") if paused else (
        "⏸ Pause", f"ui:pause:{gen}")
    return Card(text=text, notify=False,
                buttons=[[("📄 Tail", f"ui:tail:{gen}"), pause_btn,
                          ("🔄 Refresh", f"ui:refresh:{gen}")]])


@dataclass
class ApprovalCard:
    """One pending approval. Display renders from the stored payload so
    what the human sees is what the daemon's hash binds."""
    payload: str
    pane_label: str
    expires_label: str
    verdict: Verdict
    # Destination state at preview time (shell/agent/unknown + label).
    # The Approve button names it, so a tap is informed about what
    # will receive the text, not just the exact text itself.
    foreground_kind: str = "unknown"
    foreground_label: str = "unknown"
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(9))
    resolved: Optional[str] = None  # approved|denied|expired|superseded
    resolved_label: str = ""
    approved_over_red: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def render(self) -> Card:
        if self.resolved:
            icon = {"approved": "✅ Approved", "denied": "🚫 Denied",
                    "expired": "⌛ Expired",
                    "superseded": "✏️ Superseded"}[self.resolved]
            suffix = f" {self.resolved_label}" if self.resolved_label else ""
            note = (" (over 🔴 verdict)" if self.approved_over_red else "")
            return Card(text=f"{icon}{escape_html(suffix)}{note}",
                        buttons=[], notify=False)
        shown = escape_html(self.payload)
        if len(shown) > 3200:
            # Budget on the ESCAPED form (& < > expand 4-5x): slicing
            # by unescaped length duplicated escape-heavy payloads
            # and Telegram then truncated the card, cutting off the
            # foreground warning. The daemon refuses text whose exact
            # preview cannot fit, so this omission path is only for
            # direct UI use with over-long payloads.
            digest = hashlib.sha256(self.payload.encode()).hexdigest()[:12]
            keep = len(self.payload) // 2
            while keep > 0 and len(escape_html(self.payload[:keep])) \
                    + len(escape_html(self.payload[-keep:])) > 3000:
                keep = int(keep * 0.8)
            omitted = len(self.payload) - 2 * keep
            shown = (escape_html(self.payload[:keep])
                     + f"\n[…{omitted} chars omitted · sha256:{digest}…]\n"
                     + escape_html(self.payload[-keep:]))
        if self.foreground_kind == "shell":
            foreground_line = (
                f"⚠️ Foreground: {escape_html(self.foreground_label)} "
                "(shell prompt — text would run as a shell command)")
            approve_label = f"⚠️ Approve — send to {self.foreground_label}"
        elif self.foreground_kind == "agent":
            foreground_line = "Foreground: agent UI"
            approve_label = "✅ Approve — send to agent"
        else:
            foreground_line = ("⚠️ Foreground: unknown "
                               "(could not tell what will receive this)")
            approve_label = "⚠️ Approve — foreground unknown"
        text = (f"⚠️ Type into {escape_html(self.pane_label)}?\n"
                f"<code>{shown}</code>\n\n"
                f"{foreground_line}\n"
                f"{self.verdict.render_line()}\n"
                f"Expires {escape_html(self.expires_label)} · "
                f"pane {escape_html(self.pane_label)}")
        return Card(text=text, notify=True, buttons=[[
            (approve_label, f"a:{self.nonce}"),
            ("🚫 Deny", f"d:{self.nonce}"),
            ("✏️ Edit", f"e:{self.nonce}"),
        ]])

    def resolve(self, outcome: str, label: str = "") -> bool:
        """Compare-and-swap: first resolution wins, double-tap is a no-op.
        Returns True only for the winning transition."""
        if outcome not in ("approved", "denied", "expired", "superseded"):
            raise ValueError(outcome)
        with self._lock:
            if self.resolved is not None:
                return False
            self.resolved = outcome
            self.resolved_label = label
            self.approved_over_red = (
                outcome == "approved"
                and self.verdict.level is VerdictLevel.DENY)
            return True


def callback_toast(action: str, *, won: bool, known: bool) -> str:
    """Every tap is answered immediately; unknown nonce never acts."""
    if not known:
        return "Expired — send it again"
    if not won:
        return "Already resolved"
    return {"a": "Typing…", "d": "Denied. Nothing typed.",
            "e": "Send replacement text"}.get(action, "OK")


# ---------------------------------------------------------------------------
# Slice 4: result card + raw tail toggle + summary extraction
# ---------------------------------------------------------------------------

_SUMMARY_NOISE_RE = re.compile(
    r"^(PS [^\n]*>|> build\b|→\s*(Read|Glob|Grep|List|Write|Edit)\b|"
    r"\$\s|✱\s|opencode\.cmd run\b|Done\s*→|"
    r"'[^']+' is not recognized\b|CategoryInfo\b|FullyQualifiedErrorId\b|"
    r"At line:\d+ char:\d+)",
    re.IGNORECASE)
_SUMMARY_BULLET_RE = re.compile(r"^(?:[-*•]|\d+[.)])\s+")
_SUMMARY_VERDICT_RE = re.compile(
    r"\b(no blocker|blocker|verdict|ship it|do not merge|don't merge|"
    r"fix before merge|claims? match|match(?:es)? the patch|"
    r"ready to merge|not ready|approved|rejected|ship call|"
    r"fix-first|fix first)\b"
    r"|\bgrade\s*[:\-]?\s*[A-F][+-]?\b", re.IGNORECASE)
_SUMMARY_FINDING_RE = re.compile(
    r"\b(high|medium|low|critical|severity|finding|nit|bug|risk|"
    r"guard|missing|fails?|failed|error|contingent|unsafe|leak)\b",
    re.IGNORECASE)
_SUMMARY_SENTENCE_RE = re.compile(
    r"[^.!?]+(?:[.!?]+(?=\s|$)|$)")


def _summary_units(cleaned: str) -> list[tuple[str, bool]]:
    """Logical (text, is_bullet) units: chrome dropped, terminal-wrapped
    continuation lines rejoined so sentences are whole again."""
    units: list[list] = []  # [text, is_bullet]
    for raw in cleaned.split("\n"):
        line = raw.strip()
        if not line or _SUMMARY_NOISE_RE.match(line):
            continue
        if line.startswith("#"):
            heading = line.lstrip("#").strip()
            if not re.search(r"\b(grade|verdict|ship call)\b",
                             heading, re.IGNORECASE):
                continue  # heading: context, not a finding
            line = heading  # "## Grade: B+" IS the verdict
        bullet = bool(_SUMMARY_BULLET_RE.match(line))
        text = _SUMMARY_BULLET_RE.sub("", line).replace("**", "")
        text = text.replace("`", "").strip()
        if not text:
            continue
        indented = raw[:1] in (" ", "\t")
        if (units and not bullet and (indented or text[:1].islower()
                                      or units[-1][0].endswith((",", ":")))):
            units[-1][0] += " " + text  # wrapped continuation
        else:
            units.append([text, bullet])
    return [(t, b) for t, b in units]


def extract_summary(cleaned: str, *, agent_label: str) -> str:
    """Extractive v2: whole sentences only, never mid-sentence chop.

    Candidates are complete sentences (wrapped lines rejoined, shell /
    agent chrome dropped), scored verdict > findings/bullets > rest,
    selected greedily within budget, rendered verdict-first then in
    original order. A sentence too long to fit is skipped, not cut;
    if nothing complete fits, say so and point at Raw tail (which
    always carries the full output unchanged). Never invents text."""
    # Budget on the ESCAPED form: & < > expand 4-5x, and the card
    # limit applies to what Telegram receives, not the source.
    budget = SUMMARY_MAX_CHARS - len(escape_html(agent_label)) - 12
    candidates: list[tuple[int, int, str, bool]] = []  # score,pos,text,verdict
    pos = 0
    for text, bullet in _summary_units(cleaned):
        for match in _SUMMARY_SENTENCE_RE.finditer(text):
            sentence = " ".join(match.group().split())
            pos += 1
            if len(sentence) < 8 or len(escape_html(sentence)) > budget:
                continue
            if sentence.endswith((",", ":", ";")):
                continue  # fragment, not a complete unit
            verdict = bool(_SUMMARY_VERDICT_RE.search(sentence))
            score = pos  # slight recency preference
            if verdict:
                score += 1000
            if bullet:
                score += 500
            if _SUMMARY_FINDING_RE.search(sentence):
                score += 300
            if len(sentence) > 220:
                score -= 100
            candidates.append((score, pos, sentence, verdict))
    selected: list[tuple[int, str, bool]] = []
    used = 0
    for _score, pos, sentence, verdict in sorted(
            candidates, key=lambda c: -c[0]):
        if len(selected) >= 4:
            break
        cost = len(escape_html(sentence)) + 3  # bullet + newline
        if used + cost > budget:
            continue
        norm = re.sub(r"\W+", " ", sentence.lower()).strip()
        if any(norm in re.sub(r"\W+", " ", s.lower()) or
               re.sub(r"\W+", " ", s.lower()).strip() in norm
               for _p, s, _v in selected):
            continue  # near-duplicate of an already-picked sentence
        selected.append((pos, sentence, verdict))
        used += cost
    if not selected:
        return "Finished — summary unavailable, tap Raw tail."
    selected.sort(key=lambda s: (not s[2], s[0]))  # verdict first
    body = "\n".join(f"• {escape_html(s)}" for _p, s, _v in selected)
    return f"{escape_html(agent_label)}:\n{body}"



@dataclass(frozen=True)
class WaitingChoice:
    """One tappable answer. ``text`` is the exact string typed on tap
    (generated here -- y/n or a menu digit -- never pane-supplied)."""
    label: str
    text: str


_YN_RE = re.compile(
    r"(\[\s*(?:y(?:es)?\s*/\s*n(?:o)?|n(?:o)?\s*/\s*y(?:es)?)\s*\]"
    r"|\(\s*(?:y(?:es)?\s*/\s*n(?:o)?|n(?:o)?\s*/\s*y(?:es)?)\s*\)"
    r"|\by/n\s*\?\s*$)", re.IGNORECASE)
_MENU_LINE_RE = re.compile(r"^(❯|>)\s*(\d{1,2})[.)]\s+(\S.*)$"
                           r"|^(\d{1,2})[.)]\s+(\S.*)$")
_MENU_CUE_RE = re.compile(
    r"(choose|select|which|option|action|enter (a |your )?(number|choice))"
    r"|\?\s*$", re.IGNORECASE)
_CURSOR_LINE_RE = re.compile(r"^[❯>]\s*$")


def detect_waiting_choices(cleaned: str) -> tuple[WaitingChoice, ...]:
    """Conservative y/n + numbered-menu detection at the screen tail.

    Buttons are only offered when the prompt is the last thing on
    screen: a [y/n] above a returned shell prompt is history, and a
    numbered findings list is not a menu (needs a cursor marker or a
    choose/select/question cue directly above a sequential 1..n block
    ending at the tail). Anything ambiguous gets no buttons -- the
    owner can still type + approve manually."""
    lines = [l.strip() for l in cleaned.split("\n") if l.strip()]
    if not lines:
        return ()
    tail = lines[-14:]
    # y/n: last line, or second-last with a bare cursor after it.
    yn_at = None
    if _YN_RE.search(tail[-1]):
        yn_at = len(tail) - 1
    elif len(tail) >= 2 and _CURSOR_LINE_RE.match(tail[-1]) \
            and _YN_RE.search(tail[-2]):
        yn_at = len(tail) - 2
    if yn_at is not None and not _PROMPT_RE.search(tail[-1]) \
            and not re.match(r"^(PS [^>]*>|\S+@\S+[: ][^$#]*[$#])\s",
                             tail[yn_at]):
        return (WaitingChoice("✅ Yes (y)", "y"),
                WaitingChoice("🚫 No (n)", "n"))
    # Numbered menu: contiguous sequential block ending at the tail
    # (optionally followed by a bare cursor / choice prompt line).
    end = len(tail)
    if _CURSOR_LINE_RE.match(tail[-1]) or re.match(
            r"^(enter|choose|select|your choice|choice)\b.*[:>]?\s*$",
            tail[-1], re.IGNORECASE):
        end -= 1
    block: list[tuple[int, str, bool]] = []
    i = end - 1
    while i >= 0:
        m = _MENU_LINE_RE.match(tail[i])
        if not m:
            break
        cursor = m.group(1) is not None
        num = int(m.group(2) or m.group(4))
        label = (m.group(3) or m.group(5)).strip()
        block.append((num, label, cursor))
        i -= 1
    block.reverse()
    if not (2 <= len(block) <= 9):
        return ()
    if [n for n, _l, _c in block] != list(range(1, len(block) + 1)):
        return ()
    if any(len(label) < 2 for _n, label, _c in block):
        return ()
    cue = any(c for _n, _l, c in block) or (
        i >= 0 and bool(_MENU_CUE_RE.search(tail[i])))
    if not cue:
        return ()
    return tuple(
        WaitingChoice(f"{n} · {truncate_chars(label, 42)}", str(n))
        for n, label, _c in block)


@dataclass
class ResultCard:
    pane_label: str
    agent_label: str
    outcome: str  # done|waiting|error|timeout|capture
    duration_label: str
    duration_seconds: float
    summary_source: str  # cleaned pane text (untrusted)
    captured_label: str = ""
    raw_tail_text: str = ""  # cleaned, deduped, latest RAW_TAIL_MAX
    raw_lines: int = RAW_TAIL_DEFAULT
    raw_shown: bool = False
    # Done cards only: every captured transcript line (still bounded
    # by the watch transcript cap; gaps/truncation stay labelled in
    # truncation_note). Memory-only via the daemon's result-card map.
    full_output_text: str = ""
    full_lines: int = 0
    full_shown: bool = False
    full_page: int = 0
    waiting_choices: tuple[WaitingChoice, ...] = ()
    answered_label: str = ""  # set once; buttons never resurrect
    # Honest truncation labelling: capture is a screen, not
    # scrollback, so long output can scroll off before it is seen.
    truncation_note: str = ""
    raw_source_label: str = "screen, not scrollback"
    raw_page: int = 0
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(9))

    @property
    def notify(self) -> bool:
        return (self.outcome in ("error", "waiting")
                or self.duration_seconds > RESULT_NOTIFY_SECONDS)

    def _head_body(self) -> tuple[str, str]:
        pane = truncate_chars(self.pane_label, 100)
        duration = truncate_chars(self.duration_label, 20)
        if self.outcome == "done":
            head = f"✅ Done · {duration} · {pane}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
        elif self.outcome == "error":
            head = f"🔴 Error · {duration} · {pane}"
            first = next((l.strip() for l in
                          self.summary_source.split("\n") if l.strip()),
                         "unknown error")
            body = f"<code>{escape_html(truncate_chars(first, 200))}</code>"
        elif self.outcome == "waiting":
            head = f"🟠 Waiting for you · {duration} · {pane}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
            if self.answered_label:
                body += ("\n✅ Answered: " + escape_html(
                    truncate_chars(self.answered_label, 80)))
            elif self.waiting_choices:
                body += ("\nTap a choice to type it exactly "
                         "(expires in 5 minutes).")
        elif self.outcome == "capture":
            head = f"📄 Capture · {pane}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
        elif self.outcome == "timeout":
            head = f"🟡 Still working after {duration} · {pane}"
            body = "Not done yet — keep waiting or check the raw tail."
        else:
            raise ValueError(self.outcome)
        return head, body

    def _prefix(self) -> str:
        head, body = self._head_body()
        text = f"{escape_html(head)}\n{body}"
        if self.truncation_note:
            text += "\n⚠️ " + escape_html(
                truncate_chars(self.truncation_note, 500))
        return text

    def _header(self, page: int, pages: int) -> str:
        if self.full_shown:
            title = f"Full output · {self.full_lines} captured lines"
        else:
            title = f"Raw tail · {self.raw_lines} lines"
        page_note = f" · page {page + 1}/{pages}" if pages > 1 else ""
        captured = escape_html(truncate_chars(self.captured_label, 60))
        source = escape_html(truncate_chars(self.raw_source_label, 60))
        return f"{title}{page_note} · {captured} ({source})"

    def _overhead_utf16(self) -> int:
        """Actual rendered overhead around a page body, worst-case
        header (either mode, 3-digit page numbers) included."""
        titles = (f"Full output · {self.full_lines} captured lines",
                  f"Raw tail · {self.raw_lines} lines")
        header = (max(titles, key=len) + " · page 999/999 · "
                  + escape_html(truncate_chars(self.captured_label, 60))
                  + " (" + escape_html(
                      truncate_chars(self.raw_source_label, 60)) + ")")
        return utf16_len(self._prefix() + "\n\n" + header
                         + "\n<pre></pre>")

    def _pages(self, text: str) -> list[str]:
        """Split text into Telegram-sized pages by line, so long
        output pages through with Next/Prev instead of being middle-
        truncated away. Budget is UTF-16 units of the ESCAPED text
        against the actual card overhead, so escape-heavy summaries
        and astral emoji cannot push the render past 4096. A single
        over-long line is hard-truncated with a marker (the only
        lossy case, and it is labelled)."""
        budget = max(200, TELEGRAM_LIMIT - self._overhead_utf16())
        pages: list[str] = []
        current: list[str] = []
        used = 0
        for line in text.split("\n"):
            shown = line
            if utf16_len(escape_html(shown)) > budget:
                # Shrink on the escaped form: & < > expand, slicing
                # escaped HTML can split an entity.
                keep = budget // 2
                while keep > 0 and utf16_len(
                        escape_html(shown[:keep])) > budget - 30:
                    keep = int(keep * 0.8)
                shown = shown[:keep] + " […line truncated…]"
            cost = utf16_len(escape_html(shown)) + 1
            if current and used + cost > budget:
                pages.append("\n".join(current))
                current, used = [], 0
            current.append(shown)
            used += cost
        if current or not pages:
            pages.append("\n".join(current))
        return pages

    def raw_pages(self) -> list[str]:
        return self._pages(self.raw_tail_text)

    def full_pages(self) -> list[str]:
        return self._pages(self.full_output_text)

    def shown_pages(self) -> list[str]:
        """Pages for whichever output mode is currently shown."""
        return self.full_pages() if self.full_shown else self.raw_pages()

    @property
    def shown_page(self) -> int:
        return self.full_page if self.full_shown else self.raw_page

    def _shown_block(self) -> str:
        pages = self.shown_pages()
        if self.full_shown:
            self.full_page = max(0, min(self.full_page, len(pages) - 1))
            page = self.full_page
        else:
            self.raw_page = max(0, min(self.raw_page, len(pages) - 1))
            page = self.raw_page
        header = self._header(page, len(pages))
        return f"{header}\n<pre>{escape_html(pages[page])}</pre>"

    def raw_next(self) -> Card:
        # Legacy name: pages whichever mode is shown (raw or full).
        if self.full_shown:
            self.full_page = min(self.full_page + 1,
                                 len(self.full_pages()) - 1)
        else:
            self.raw_page = min(self.raw_page + 1,
                                len(self.raw_pages()) - 1)
            self.raw_shown = True
        return self.render()

    def raw_prev(self) -> Card:
        if self.full_shown:
            self.full_page = max(self.full_page - 1, 0)
        else:
            self.raw_page = max(self.raw_page - 1, 0)
            self.raw_shown = True
        return self.render()

    def render(self) -> Card:
        text = self._prefix()
        if self.raw_shown or self.full_shown:
            text += "\n\n" + self._shown_block()
        buttons: ButtonRows = []
        if (self.outcome == "waiting" and self.waiting_choices
                and not self.answered_label):
            if len(self.waiting_choices) == 2 and \
                    self.waiting_choices[0].text == "y":
                buttons.append([
                    (c.label, f"ans:{self.nonce}:{idx}")
                    for idx, c in enumerate(self.waiting_choices)])
            else:
                buttons.extend(
                    [(c.label, f"ans:{self.nonce}:{idx}")]
                    for idx, c in enumerate(self.waiting_choices))
        main_row = [
            ("📄 Raw tail" if not self.raw_shown else "📄 Hide tail",
             f"r:{self.nonce}"),
        ]
        if self.outcome == "done" and self.full_output_text:
            main_row.append((
                "📄 Full output" if not self.full_shown
                else "📄 Hide full", f"f:{self.nonce}"))
        main_row.append(("↩️ Reply", f"reply:{self.nonce}"))
        buttons.append(main_row)
        if (self.raw_shown or self.full_shown) \
                and len(self.shown_pages()) > 1:
            page = max(0, min(self.shown_page,
                              len(self.shown_pages()) - 1))
            buttons.append([
                ("⬅️ Prev", f"rp:{self.nonce}"),
                (f"{page + 1}/{len(self.shown_pages())}",
                 f"noop:{self.nonce}"),
                ("Next ➡️", f"rn:{self.nonce}"),
            ])
        if self.outcome == "timeout":
            main_row.insert(0, ("⏳ Keep waiting", f"w:{self.nonce}"))
        return Card(text=text, buttons=buttons,
                    notify=self.notify)

    def toggle_raw(self) -> Card:
        self.raw_shown = not self.raw_shown
        if self.raw_shown:
            self.full_shown = False  # one output mode at a time
        return self.render()

    def toggle_full(self) -> Card:
        self.full_shown = not self.full_shown
        if self.full_shown:
            self.raw_shown = False
        return self.render()


# ---------------------------------------------------------------------------
# Foreground classification (what will receive typed text?)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ForegroundInfo:
    kind: str   # shell | agent | unknown (safety kind; fail-closed)
    label: str  # PowerShell | cmd | shell | agent UI | unknown
    # Display-only sub-evidence for honest status headlines. It must
    # never feed a send decision: kind alone gates typing.
    # shell: "bare" | "partial" (input already typed at the prompt)
    # agent: "input" (input box) | "busy" (interrupt hint on screen)
    #        | "waiting" (waiting prompt at the tail)
    # unknown: ""
    detail: str = ""


_SHELL_PROMPT_RES = (
    # Prompt alone OR prompt + partially typed input: typed text
    # would append to that partial command and Enter executes it.
    # Group 1 captures the partial input, if any, so status can
    # tell a bare prompt (idle) from a half-typed command.
    (re.compile(r"^(?:\([^)]+\)\s*)?PS\s+\S[^>]*>(?:\s+(.*))?$"),
     "PowerShell"),
    (re.compile(r"^(?:\([^)]+\)\s*)?[A-Za-z]:\\[^>]*>(?:\s+(.*))?$"),
     "cmd"),
    (re.compile(r"^\S+@\S+[:\s][^$#]*[$#](?:\s+(.*))?$"), "shell"),
    (re.compile(r"^\S+@\S+\s+[^>]*>(?:\s+(.*))?$"), "shell"),  # fish
    (re.compile(r"^(?:\([^)]+\)\s*)?(?:~|/[\w.\-/]*)\s*[$#%]\s*$"),
     "shell"),
    (re.compile(r"^\S+\s+[$#%]\s*$"), "shell"),  # generic prompt
    (re.compile(r"^[$#]\s*$"), "shell"),
)
# Strong agent evidence only, split by what it proves for display:
# an interrupt hint means the agent is BUSY (not idle-ready), an
# input-box hint means it is ready for a message. Agent-related
# OUTPUT (mentions of opencode/codex/thinking, a historical [y/n])
# proves nothing about what receives typed text: a running shell
# program printing those words would otherwise classify as agent.
_AGENT_BUSY_RE = re.compile(
    # OpenCode's busy line reads "esc interrupt" (no "to", live
    # 2026-12-24, between the model line and the footer); other
    # TUIs spell it "esc to interrupt". Both mean work in flight.
    r"(esc (?:to )?interrupt|ctrl\+c to (interrupt|stop|cancel))",
    re.IGNORECASE)
_AGENT_INPUT_RE = re.compile(
    r"(ask anything|type a message|message opencode|"
    r"press enter to send)", re.IGNORECASE)
_AGENT_MARKER_RE = re.compile(
    _AGENT_BUSY_RE.pattern + "|" + _AGENT_INPUT_RE.pattern,
    re.IGNORECASE)
_AGENT_CURSOR_RE = re.compile(r"^[❯›]\s*$")  # bare > is ambiguous
# OpenCode idle TUI: its input box carries no "ask anything" hint,
# so the generic input markers miss it and every prose send needed
# the override tap (live 2026-12-24). Cleaned tail shape is a
# model line directly above a footer line:
#   Build · <model> OpenCode
#   ~/dev/project   84.8K (42%) · 99.8% cache   ctrl+p commands
# (box-drawing input frame is stripped by clean_pane_text). This
# is the typing-safety gate, so neither line alone counts -- a
# shell program printing "ctrl+p commands" or quoting a model
# line proves nothing. Both lines, adjacent, footer LAST, with a
# path and context/cache stats in the footer: a program would
# have to reproduce the whole TUI tail, and if it then exits the
# shell prompt below still wins (checked first). Anything looser
# (wrapped footer, extra line between, missing stats) stays
# unknown and fails closed to the override tap.
_OPENCODE_MODEL_RE = re.compile(r"^[\w][\w-]*\s+·\s+.+\sOpenCode$")
_OPENCODE_FOOTER_RE = re.compile(
    r"^(?:~[\w.\-/]*|/[\w.\-/]+|[A-Za-z]:\\[^\s]+)\s+.*"
    r"(?:\d+(?:\.\d+)?[KM]?\s*\(\d+%\)|\d+(?:\.\d+)?%\s+cache)"
    r".*\bctrl\+p commands$")


def _opencode_idle_input(lines: list[str]) -> bool:
    """True only for the combined OpenCode idle tail (see above):
    footer as the last non-empty line, model line immediately
    above it. ``lines`` are stripped non-empty cleaned lines."""
    return (len(lines) >= 2
            and _OPENCODE_FOOTER_RE.match(lines[-1]) is not None
            and _OPENCODE_MODEL_RE.match(lines[-2]) is not None)


def classify_foreground(cleaned: str) -> ForegroundInfo:
    """Classify what is foreground at the screen tail.

    Only the last non-empty line can prove a shell prompt: a
    ``PS C:\\>`` quoted mid-screen in agent output is history, not
    the destination (negative control). A prompt with partially
    typed input is still a shell. Agent requires strong input-box
    evidence (cursor, waiting prompt at the tail, interrupt hint,
    or the combined OpenCode idle model-line + footer tail);
    agent-related output alone is unknown. Anything else is
    honestly unknown -- callers must fail closed to a warning,
    never assume agent.
    """
    lines = [l.strip() for l in cleaned.split("\n") if l.strip()]
    if not lines:
        return ForegroundInfo("unknown", "unknown")
    last = lines[-1]
    for pattern, label in _SHELL_PROMPT_RES:
        match = pattern.match(last)
        if match:
            partial = (match.group(1)
                       if match.lastindex else None)
            return ForegroundInfo(
                "shell", label,
                "partial" if partial and partial.strip() else "bare")
    tail = "\n".join(lines[-8:])
    # Waiting beats busy beats input box: a busy agent TUI often
    # shows its input box AND an interrupt hint, and headlining
    # that "idle — ready" would lie. Kind stays "agent" for all
    # three; only the display detail differs.
    if detect_waiting_choices(cleaned):
        return ForegroundInfo("agent", "agent UI", "waiting")
    if _AGENT_BUSY_RE.search(tail):
        return ForegroundInfo("agent", "agent UI", "busy")
    if _AGENT_CURSOR_RE.match(last) or _AGENT_INPUT_RE.search(tail) \
            or _opencode_idle_input(lines):
        return ForegroundInfo("agent", "agent UI", "input")
    return ForegroundInfo("unknown", "unknown")


# Conservative shell-command shape: known executables / paths only.
# English prose that happens to start with a verb ("Review the
# packet", "make sure...", "echo the finding", "git status is
# clean, explain") must NOT match -- that prose typed into a shell
# is exactly the accident this guard exists to prevent. Verbs are
# case-sensitive lowercase (commands are typed lowercase; prose
# capitalizes), PowerShell cmdlets PascalCase.
_SHELL_VERB_RE = re.compile(
    r"^(?:python3?|py|pip3?|npm|npx|node|deno|bun|cargo|"
    r"opencode|Muse|codex|aider|rex|muse-rex|muse-tg|ls|dir|cd|pwd|"
    r"ssh|scp|docker|kubectl|pytest|"
    r"Get-\w+|Set-\w+|New-\w+|Remove-\w+|Start-\w+|Stop-\w+|"
    r"Invoke-\w+|Test-\w+|Select-\w+|Where-\w+|ForEach-\w+)\b")
_GIT_COMMAND_RE = re.compile(
    r"^git\s+(?:status|diff|log|push|pull|commit|add|branch|"
    r"checkout|switch|clone|fetch|merge|rebase|stash|show|"
    r"rev-parse|restore|reset|tag|remote|config|init|mv|rm)\b"
    r"(?![^\n]*,\s+(?:explain|review|fix|please)\b)")
_EXE_RE = re.compile(
    r"^(?i:[\w.\-\\/:]+\.(?:cmd|exe|bat|ps1|sh))\b")
_PATH_RE = re.compile(r"^(?:\.{1,2}[\\/]\S+|[A-Za-z]:\\\S+|/\S+/\S+)")
# Second token that still looks like a command invocation, not prose
# ("opencode.cmd run ..." yes; "something.exe is broken" no).
_COMMAND_ARG_RE = re.compile(
    r"^(?:run|exec|start|build|test|check|doctor|status|capture|"
    r"send|watch|sessions|install|update|--?[\w-]+|[\"\']|\S*[\\/]\S*)$")


def looks_like_shell_command(text: str) -> bool:
    """True only for text shaped like an intentional shell command.
    Used to decide whether a shell foreground needs a second,
    explicit override tap (prose) or the informed Approve tap on a
    card that already named the shell is enough (command)."""
    text = text.strip()
    if not text:
        return False
    if _GIT_COMMAND_RE.match(text):
        return True
    if _SHELL_VERB_RE.match(text):
        return True
    match = _EXE_RE.match(text) or _PATH_RE.match(text)
    if match:
        rest = text[match.end():].strip()
        if not rest:
            return True
        return bool(_COMMAND_ARG_RE.match(rest.split()[0]))
    return False


def stitch_lines(existing: list[str],
                 new: list[str]) -> tuple[list[str], bool]:
    """Stitch a fresh screen onto a transcript. Returns (lines, gap).

    Capture is a screen window, not scrollback: periodic captures
    during a watch are stitched before lines scroll off. Anchors on
    the last transcript lines found in the new screen (tolerating a
    changed status line at the tail) and appends only what follows.
    Repeated lines (``}``, separators, prompts) are disambiguated by
    surrounding-context match, never by blindly taking the last
    occurrence, which would skip intervening new lines silently.
    No anchor in the last 12 lines = output scrolled faster than
    polling: gap=True, separator inserted, never silently merged.
    """
    existing = [l for l in existing]
    new = [l for l in new if l.strip()]
    if not new:
        return existing, False
    if not existing:
        return list(new), False
    if existing[-len(new):] == new:
        return existing, False  # same screen re-captured
    for back in range(min(12, len(existing))):
        anchor = existing[-1 - back]
        if not anchor.strip() or anchor.startswith("[…"):
            continue
        positions = [i for i, l in enumerate(new) if l == anchor]
        if not positions:
            continue
        def context_score(pos: int) -> int:
            score = 0
            # Lines before the anchor matching transcript context.
            step = 1
            while (pos - step >= 0
                   and len(existing) - 1 - back - step >= 0
                   and new[pos - step]
                   == existing[len(existing) - 1 - back - step]):
                score += 1
                step += 1
            # Lines after the anchor matching what transcript has.
            following = existing[len(existing) - back:] if back else []
            step = 0
            while (step < len(following) and pos + 1 + step < len(new)
                   and new[pos + 1 + step] == following[step]):
                score += 1
                step += 1
            return score
        pos = max(positions, key=lambda p: (context_score(p), p))
        following = existing[len(existing) - back:] if back else []
        matched = 0
        while (matched < len(following)
               and pos + 1 + matched < len(new)
               and new[pos + 1 + matched] == following[matched]):
            matched += 1
        return existing + new[pos + 1 + matched:], False
    return existing + ["[…output scrolled between captures…]"] + new, True


# ---------------------------------------------------------------------------
# Auto-reply classification (screen heuristics; daemon owns lifecycle)
# ---------------------------------------------------------------------------

_WAITING_RE = re.compile(
    r"(\[y/n\]|\(y/n\)|\[yes/no\]|press enter|waiting for (input|approval)|"
    r"^\s*[❯>]\s*\d+[.)]\s+\S)",
    re.IGNORECASE | re.MULTILINE)
_ERROR_RE = re.compile(
    r"(traceback \(most recent call last\)|^\s*(error|fatal|exception)"
    r"\s*[:\-]|commandnotfoundexception|syntaxerror\s*:|"
    r"^\s*\d+\s+(failed|failing)\b|tests? failed\b)",
    re.IGNORECASE | re.MULTILINE)
_PROMPT_RE = re.compile(
    r"(^PS [^\n]*>\s*$|^[^\n]*[$#%]\s*$|^\s*>\s*$)", re.MULTILINE)
_WORKING_RE = re.compile(
    r"(working|running|thinking|loading|building|reviewing|"
    r"deepseek|opencode\.cmd run)", re.IGNORECASE)
# Interactive agent TUI idle: input box back, no interrupt hint.
# OpenCode stays open after finishing (no shell prompt returns);
# its footer is the idle evidence (2026-12-24 bio run timed out
# instead of Done). Busy marker vetoes both shapes.
_AGENT_IDLE_RE = re.compile(
    r"(ctrl\+p commands|ask anything|type a message|"
    r"message opencode|press enter to send)", re.IGNORECASE)


def classify_pane(cleaned: str) -> str:
    """done|waiting|error|working from cleaned screen tail.

    Conservative: waiting markers win; done requires a shell
    prompt as the last non-empty line (agent exited / command
    ended) or an idle agent TUI (input box/footer back, no
    interrupt hint). Anything else is working, so auto-reply
    times out honestly rather than claiming completion from
    ambiguous output. Poll-side changed+stable gating means an
    idle footer alone never fires on the pre-send screen.
    """
    lines = [l for l in cleaned.split("\n") if l.strip()]
    if not lines:
        return "working"
    tail = "\n".join(lines[-12:])
    # Prompt returned = command ended, even if output mentions
    # errors or a historical [y/n] (a review discussing "tests
    # failed" above a shell prompt is done, not waiting/error).
    if _PROMPT_RE.search(lines[-1]) and not _WORKING_RE.search(lines[-1]):
        return "done"
    if detect_waiting_choices(cleaned) or _WAITING_RE.search(tail):
        return "waiting"
    if _AGENT_BUSY_RE.search(tail):
        return "working"
    if _AGENT_IDLE_RE.search("\n".join(lines[-8:])):
        return "done"
    if _ERROR_RE.search(tail):
        return "error"
    return "working"


def opencode_idle_done(cleaned: str) -> bool:
    """Strong-evidence OpenCode idle for the watch fast path.

    True only for the exact combined tail classify_foreground
    trusts for typing (model line directly above the stats
    footer, footer last) with no busy or waiting marker in the
    tail. Deliberately stricter than classify_pane's single-
    phrase idle rule: the daemon uses this to fire Done on the
    first poll that sees it instead of requiring the screen to
    be stable across two polls, so a lone "ctrl+p commands", a
    busy "esc interrupt" line breaking the pair, or a waiting
    menu above the pair must all stay on the slow path. The
    daemon still owns the changed-from-baseline, watch-age, and
    first-observation gates; this is screen evidence only."""
    lines = [l.strip() for l in cleaned.split("\n") if l.strip()]
    if not _opencode_idle_input(lines):
        return False
    tail = "\n".join(lines[-12:])
    if _AGENT_BUSY_RE.search(tail):
        return False
    if detect_waiting_choices(cleaned) or _WAITING_RE.search(tail):
        return False
    return True


# ---------------------------------------------------------------------------
# Slice 3: pinned status card manager (throttled edits, stale labelling)
# ---------------------------------------------------------------------------

class Transport(Protocol):
    def send(self, chat_id: int, card: Card) -> int: ...
    def edit(self, chat_id: int, message_id: int, card: Card) -> None: ...
    def pin(self, chat_id: int, message_id: int) -> None: ...
    def answer_callback(self, callback_id: str, text: str) -> None: ...


_MISSING_MESSAGE_MARKERS = (
    "message to edit not found", "message to pin not found",
    "message_id_invalid")


def is_missing_message_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(marker in text for marker in _MISSING_MESSAGE_MARKERS)


class StatusCardManager:
    """One pinned message per chat, edited in place, min-interval
    throttled with coalescing. Relay-down renders last-known + stale,
    never claims live.

    Pinning is best-effort and never gates an edit: a pin refusal
    (permissions, 429, ...) leaves the card unpinned for a retry on
    the next show, but the edit still lands. A pin/edit
    not-found means the card was deleted: recreate it (unless the
    caller is clearing, where a missing card is already clear)."""

    def __init__(self, transport: Transport, chat_id: int,
                 clock: Callable[[], float]):
        self.transport = transport
        self.chat_id = chat_id
        self.clock = clock
        self.message_id: Optional[int] = None
        self._pinned = False
        self._last_edit = 0.0
        self._pending: Optional[Card] = None
        self._last_card: Optional[Card] = None

    def _try_pin(self) -> Optional[Exception]:
        """Best-effort pin. Returns None when pinned (or already
        pinned), else the pin exception; never raises, so a pin
        failure can never block the edit that follows it."""
        if self._pinned or self.message_id is None:
            return None
        try:
            self.transport.pin(self.chat_id, self.message_id)
        except Exception as exc:
            return exc  # retried on the next show
        self._pinned = True
        return None

    def _create(self, card: Card) -> str:
        try:
            self.message_id = self.transport.send(self.chat_id, card)
        except Exception:
            self._pending = card
            raise
        self._last_card, self._last_edit = card, self.clock()
        self._pending = None
        self._pinned = False
        # Pin refusal on a just-sent card (incl. a spurious
        # not-found) must not fail the create or spawn duplicates:
        # keep the card, retry the pin on the next show, and only
        # an existing-card pin/edit not-found triggers recreate.
        self._try_pin()
        return "created"

    def _recreate(self, card: Card) -> str:
        self.message_id = None
        self._pinned = False
        self._last_card = None
        self._pending = None
        return self._create(card)

    def show(self, card: Card, *, force: bool = False,
             recreate_if_missing: bool = True) -> str:
        """Returns created|edited|coalesced|unchanged.

        The newest card always supersedes a coalesced one: a
        successful flush clears _pending so tick() can never
        resurrect an older card (e.g. working+activity) over a
        force-flushed pause/clear card, and a failed flush keeps
        THIS card as the pending retry, never the older one.
        recreate_if_missing=False is for terminal clear edits:
        a deleted card is already clear, so the not-found is
        surfaced to the caller instead of sending a new card."""
        if self.message_id is None:
            return self._create(card)
        pin_exc = self._try_pin()
        if pin_exc is not None and is_missing_message_error(pin_exc):
            # Adopted card was deleted while the daemon was down:
            # pin-not-found is edit-not-found — recreate, never
            # retry the dead pin forever.
            if recreate_if_missing:
                return self._recreate(card)
            self._pending = card
            raise pin_exc
        if card == self._last_card and self._pending is None:
            return "unchanged"
        now = self.clock()
        if not force and now - self._last_edit < STATUS_EDIT_MIN_INTERVAL:
            self._pending = card  # coalesce: only latest survives
            return "coalesced"
        try:
            self._flush(card, now)
        except Exception as exc:
            if is_missing_message_error(exc) and recreate_if_missing:
                return self._recreate(card)
            self._pending = card  # retry the newest, drop the older
            raise
        self._pending = None
        return "edited"

    def tick(self) -> bool:
        """Flush a coalesced edit once the throttle window passes."""
        if self._pending is None or self.message_id is None:
            return False
        if self._pending == self._last_card:
            self._pending = None  # already on screen; nothing to flush
            return False
        now = self.clock()
        if now - self._last_edit < STATUS_EDIT_MIN_INTERVAL:
            return False
        card = self._pending
        try:
            self._flush(card, now)
        except Exception as exc:
            if is_missing_message_error(exc):
                # Card deleted under a coalesced edit: recreate
                # with the newest card instead of retrying the
                # dead id every throttle window.
                self._recreate(card)
                return True
            self._pending = card  # retry, do not lose the edit
            # Back off one throttle window: a failing edit (e.g.
            # Telegram 429) must not retry on every poll loop.
            self._last_edit = now
            raise
        self._pending = None
        return True

    def _flush(self, card: Card, now: float) -> None:
        assert self.message_id is not None
        self.transport.edit(self.chat_id, self.message_id, card)
        self._last_card, self._last_edit = card, now

    def mark_relay_down(self, *, pane_label: str, agent_label: str,
                        last_known_label: str) -> str:
        card = render_status_card(
            pane_label=pane_label, agent_label=agent_label,
            state=PaneState.RELAY_DOWN,
            updated_label=f"{last_known_label} (stale)",
            relay_healthy=False)
        return self.show(card, force=True)
