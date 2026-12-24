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
    ERROR = "🔴 error"
    PAUSED = "🔴 paused"
    RELAY_DOWN = "⚫ relay down (last known)"


def render_status_card(*, pane_label: str, agent_label: str,
                       state: PaneState, updated_label: str,
                       relay_healthy: bool = True,
                       paused: bool = False,
                       generation: Optional[int] = None) -> Card:
    """Header is labels only -- never pane content (preview leak).

    Buttons carry the state generation they were rendered for; the
    daemon refuses taps whose generation is stale, so an old status
    card cannot undo a later local pause or disclose a capture.
    generation=None renders deliberately stale (relay-down) buttons.
    """
    relay = "relay healthy" if relay_healthy else "relay down"
    text = (f"🦖 {escape_html(pane_label)} · {escape_html(agent_label)}\n"
            f"{state.value} · updated {escape_html(updated_label)}\n"
            f"Supervisor: watching · {relay}")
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
            digest = hashlib.sha256(self.payload.encode()).hexdigest()[:12]
            keep = 1500
            omitted = len(self.payload) - 2 * keep
            shown = (escape_html(self.payload[:keep])
                     + f"\n[…{omitted} chars omitted · sha256:{digest}…]\n"
                     + escape_html(self.payload[-keep:]))
        text = (f"⚠️ Type into {escape_html(self.pane_label)}?\n"
                f"<code>{shown}</code>\n\n"
                f"{self.verdict.render_line()}\n"
                f"Expires {escape_html(self.expires_label)} · "
                f"pane {escape_html(self.pane_label)}")
        return Card(text=text, notify=True, buttons=[[
            ("✅ Approve", f"a:{self.nonce}"),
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
    r"ready to merge|not ready|approved|rejected)\b", re.IGNORECASE)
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
            continue  # heading: context for raw tail, not a finding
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
    budget = SUMMARY_MAX_CHARS - len(agent_label) - 12
    candidates: list[tuple[int, int, str, bool]] = []  # score,pos,text,verdict
    pos = 0
    for text, bullet in _summary_units(cleaned):
        for match in _SUMMARY_SENTENCE_RE.finditer(text):
            sentence = " ".join(match.group().split())
            pos += 1
            if len(sentence) < 8 or len(sentence) > budget:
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
        cost = len(sentence) + 3  # bullet marker + newline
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
    raw_tail_text: str = ""  # cleaned, deduped
    raw_lines: int = RAW_TAIL_DEFAULT
    raw_shown: bool = False
    waiting_choices: tuple[WaitingChoice, ...] = ()
    answered_label: str = ""  # set once; buttons never resurrect
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(9))

    @property
    def notify(self) -> bool:
        return (self.outcome in ("error", "waiting")
                or self.duration_seconds > RESULT_NOTIFY_SECONDS)

    def _raw_block(self) -> str:
        body = self.raw_tail_text
        header = (f"Raw tail · {self.raw_lines} lines · "
                  f"{self.captured_label} (screen, not scrollback)")
        # Fit Telegram limit: shrink tail, then truncate middle w/ marker.
        for keep in (None, 20, 10):
            candidate = body if keep is None else tail_lines(body, keep)
            block = f"{header}\n<pre>{escape_html(candidate)}</pre>"
            if len(block) <= TELEGRAM_LIMIT - 600:
                return block
        budget = TELEGRAM_LIMIT - 700
        marker = "\n[…middle truncated…]\n"
        # Shrink on the escaped form: & < > expand, and slicing escaped
        # HTML can split an entity or tag and Telegram rejects the edit.
        keep = budget // 2
        while keep > 0:
            truncated = body[:keep] + marker + body[-keep:]
            block = f"{header}\n<pre>{escape_html(truncated)}</pre>"
            if len(block) <= budget:
                return block
            keep = int(keep * 0.8)
        return f"{header}\n<pre>{escape_html(marker.strip())}</pre>"

    def render(self) -> Card:
        if self.outcome == "done":
            head = f"✅ Done · {self.duration_label} · {self.pane_label}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
        elif self.outcome == "error":
            head = f"🔴 Error · {self.duration_label} · {self.pane_label}"
            first = next((l.strip() for l in
                          self.summary_source.split("\n") if l.strip()),
                         "unknown error")
            body = f"<code>{escape_html(truncate_chars(first, 200))}</code>"
        elif self.outcome == "waiting":
            head = f"🟠 Waiting for you · {self.duration_label} · {self.pane_label}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
            if self.answered_label:
                body += f"\n✅ Answered: {escape_html(self.answered_label)}"
            elif self.waiting_choices:
                body += ("\nTap a choice to type it exactly "
                         "(expires in 5 minutes).")
        elif self.outcome == "capture":
            head = f"📄 Capture · {self.pane_label}"
            body = extract_summary(self.summary_source,
                                   agent_label=self.agent_label)
        elif self.outcome == "timeout":
            head = (f"🟡 Still working after {self.duration_label} · "
                    f"{self.pane_label}")
            body = "Not done yet — keep waiting or check the raw tail."
        else:
            raise ValueError(self.outcome)
        text = f"{escape_html(head)}\n{body}"
        if self.raw_shown:
            text += "\n\n" + self._raw_block()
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
        buttons.append([
            ("📄 Raw tail" if not self.raw_shown else "📄 Hide tail",
             f"r:{self.nonce}"),
            ("↩️ Reply", f"reply:{self.nonce}"),
        ])
        if self.outcome == "timeout":
            buttons[-1].insert(0, ("⏳ Keep waiting", f"w:{self.nonce}"))
        return Card(text=text, buttons=buttons,
                    notify=self.notify)

    def toggle_raw(self) -> Card:
        self.raw_shown = not self.raw_shown
        return self.render()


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


def classify_pane(cleaned: str) -> str:
    """done|waiting|error|working from cleaned screen tail.

    Conservative: waiting/error markers win; done requires a shell
    prompt as the last non-empty line (agent exited / command ended).
    Anything else is working, so auto-reply times out honestly rather
    than claiming completion from ambiguous output.
    """
    lines = [l for l in cleaned.split("\n") if l.strip()]
    if not lines:
        return "working"
    tail = "\n".join(lines[-12:])
    if detect_waiting_choices(cleaned) or _WAITING_RE.search(tail):
        return "waiting"
    # Prompt returned = command ended, even if output mentions errors
    # (a review discussing "tests failed" is done, not an error state).
    if _PROMPT_RE.search(lines[-1]) and not _WORKING_RE.search(lines[-1]):
        return "done"
    if _ERROR_RE.search(tail):
        return "error"
    return "working"


# ---------------------------------------------------------------------------
# Slice 3: pinned status card manager (throttled edits, stale labelling)
# ---------------------------------------------------------------------------

class Transport(Protocol):
    def send(self, chat_id: int, card: Card) -> int: ...
    def edit(self, chat_id: int, message_id: int, card: Card) -> None: ...
    def pin(self, chat_id: int, message_id: int) -> None: ...
    def answer_callback(self, callback_id: str, text: str) -> None: ...


class StatusCardManager:
    """One pinned message per chat, edited in place, min-interval
    throttled with coalescing. Relay-down renders last-known + stale,
    never claims live."""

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

    def show(self, card: Card, *, force: bool = False) -> str:
        """Returns created|edited|coalesced|unchanged."""
        if self.message_id is None:
            self.message_id = self.transport.send(self.chat_id, card)
            self._last_card, self._last_edit = card, self.clock()
            self.transport.pin(self.chat_id, self.message_id)
            self._pinned = True
            return "created"
        if not self._pinned:
            self.transport.pin(self.chat_id, self.message_id)
            self._pinned = True
        if card == self._last_card and self._pending is None:
            return "unchanged"
        now = self.clock()
        if not force and now - self._last_edit < STATUS_EDIT_MIN_INTERVAL:
            self._pending = card  # coalesce: only latest survives
            return "coalesced"
        self._flush(card, now)
        return "edited"

    def tick(self) -> bool:
        """Flush a coalesced edit once the throttle window passes."""
        if self._pending is None or self.message_id is None:
            return False
        now = self.clock()
        if now - self._last_edit < STATUS_EDIT_MIN_INTERVAL:
            return False
        card = self._pending
        try:
            self._flush(card, now)
        except Exception:
            self._pending = card  # retry next tick, do not lose the edit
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
