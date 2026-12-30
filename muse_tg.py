#!/usr/bin/env python3
"""muse-tg: Telegram front door to one Rex pane, approval-gated.

Stack: Telegram (phone) -> this daemon (Windows PC, long polling, no
public port) -> muse-rex-bridge guard/audit -> Rex Server pane.
Muse (or any supervisor) can still watch the same pane via the bridge.

Ruthless MVP scope: ONE paired owner, ONE private chat, ONE pane,
foreground or detached daemon. No topics, no multi-agent, no service install,
no webhook.

Security model (see README for the full version)
------------------------------------------------
* The bot token is entered only via a hidden local prompt and stored
  only as a Windows DPAPI-encrypted blob (bound to the Windows user).
  Never argv, never env, never plaintext file, never chat. On
  non-Windows, ``run --token-prompt`` keeps it in memory only.
* Pairing is a one-time, expiring, attempt-limited code generated
  locally (``muse-tg pair``), stored only as a SHA-256 hash. First
  pairing wins; re-pairing requires a local ``unpair`` first.
* Every update must come from the paired owner in the paired private
  chat. Groups, channels, bots, forwards, edited messages and stale
  (queued-while-offline) messages are ignored. Strangers get silence.
* Plain text is never typed on arrival. It becomes a single pending
  approval (in memory only, hash-bound, single-use nonce, 5-minute
  expiry) and is typed only when the owner taps Approve. Pause,
  unpair, kill, pane change and daemon restart all invalidate it.
  Approval also binds destination state: the card names the pane
  foreground (shell/agent/unknown), the pane is re-captured at
  Approve, and prose headed for a shell prompt (or an unknown /
  changed foreground) needs a second explicit override tap, so
  approved prose cannot execute as shell input by accident.
* The post-send auto-reply watch is persisted with no pane/message text so a relay restart resumes it or reports it lost instead of
  silently dropping the result card; startup also reports that
  messages queued while offline were dropped.
* State carries a generation counter bumped by every security-relevant
  change; approvals are bound to the generation they were created in,
  and state is re-read from disk immediately before typing, so a local
  ``unpair``/``pause`` takes effect even while the daemon runs.
* Audit is hash-only JSONL (no message or pane text ever), fail-closed
  for sends and captures. The bridge adds its own audit entry per send.
* Telegram bot chats are NOT end-to-end encrypted. Anything captured
  from the pane and sent to Telegram should be treated as visible to
  Telegram. Do not point this at panes handling secrets.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator, Optional, Protocol, Sequence

import muse_tg_ui as ui

__version__ = "0.2.0"

PAIRING_TTL_SECONDS = 600          # 10 minutes
PAIRING_MAX_ATTEMPTS = 5
APPROVAL_TTL_SECONDS = 300         # 5 minutes
MESSAGE_MAX_AGE_SECONDS = 300      # queued-while-offline messages die
MESSAGE_MAX_FUTURE_SECONDS = 120   # clock-skew allowance
MAX_SEND_CHARS = 1500              # preview must show the exact text
MAX_CAPTURE_CHARS = 3000           # Telegram message limit is 4096
CAPTURE_COOLDOWN_SECONDS = 5.0
REFUSED_AUDIT_MIN_INTERVAL = 60.0  # stranger spam must not fill the disk
AUTO_REPLY_POLL_SECONDS = 5.0      # capture poll while watching a send
AUTO_REPLY_TIMEOUT_SECONDS = 600.0  # then one honest still-working card
AUTO_REPLY_STABLE_POLLS = 2        # same screen twice before firing
# Fast Done: the strong OpenCode idle pair (ui.opencode_idle_done)
# fires on the first poll that sees it, no second stable screen --
# but only once the watch is this old. The first poll after a send
# can catch the prompt echo with the idle pair still adjacent
# before the agent reacts; by 10s the normal two-stable rule
# would fire anyway, so the age gate costs genuinely fast answers
# nothing and the gain lands where it matters (a long run whose
# finish is caught on the first idle poll instead of the second).
AUTO_REPLY_FAST_DONE_MIN_SECONDS = 10.0
FOREGROUND_CAPTURE_MIN_INTERVAL = 5.0  # status refresh capture throttle
TRANSCRIPT_MAX_LINES = 400         # stitched watch transcript cap
TRANSCRIPT_MAX_CHARS = 30000
STATUS_QUIET_SECONDS = 90.0        # no screen change this long = quiet
STATUS_REFRESH_SECONDS = 30.0      # pinned-card age refresh while watching
STATUS_ACTIVITY_TTL_SECONDS = 300.0  # finished-watch activity expiry
STATUS_FOREGROUND_STALE_SECONDS = 120.0  # older check = stale caveat
ACTIVITY_MAX_CHARS = 120           # last-activity line truncation
STATUS_RETRY_INITIAL_SECONDS = 10.0  # failed status edit/clear retry
STATUS_RETRY_MAX_SECONDS = 60.0      # retry backoff cap

# Windows os.open defaults to text mode: writing a DPAPI blob then
# translates every 0x0A byte to CRLF and corrupts it (dogfood
# 2026-12-29: stored blob grew by exactly its LF count and no
# decrypt could open it). Every os.open write here is bytes.
_O_BINARY = getattr(os, "O_BINARY", 0)

_TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Mirrors muse-rex-bridge target charset so set-pane cannot accept a
# target the bridge will always reject.
_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]*$")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _truncate_utf16(text: str, max_units: int, *, keep_tail: bool = False) -> str:
    """Truncate to a Telegram UTF-16-unit budget without splitting pairs."""
    if _utf16_units(text) <= max_units:
        return text
    out, used = [], 0
    chars = reversed(text) if keep_tail else iter(text)
    for ch in chars:
        width = 2 if ord(ch) > 0xFFFF else 1
        if used + width > max_units:
            break
        out.append(ch)
        used += width
    if keep_tail:
        out.reverse()
    return "".join(out)


def sanitize_pane(text: str) -> str:
    """Strip ANSI/control/format chars and cap pane text for Telegram.
    Category Cf (bidi overrides, zero-width) is stripped so pane output
    cannot visually spoof the owner in Telegram."""
    cleaned = _CONTROL_RE.sub("", _ANSI_RE.sub("", text.replace("\t", "    ")))
    cleaned = "".join(c for c in cleaned if unicodedata.category(c) != "Cf")
    if _utf16_units(cleaned) > MAX_CAPTURE_CHARS:
        cleaned = "[earlier output truncated]\n" + _truncate_utf16(
            cleaned, MAX_CAPTURE_CHARS, keep_tail=True)
    return cleaned


def format_duration(seconds: float) -> str:
    """Human duration for status ages: 45s, 2m 10s, 1h 05m."""
    total = int(max(0.0, seconds))
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m {total % 60:02d}s"
    return f"{total // 3600}h {(total % 3600) // 60:02d}m"


def activity_line(cleaned: str) -> str:
    """Last non-empty pane line, sanitized + truncated, for status.

    Memory-only display text: callers must never persist or log it
    (watch.json / audit carry no pane text). Control/format chars are
    stripped again here so the helper is safe on unsanitized input.
    """
    lines = [l.strip() for l in cleaned.split("\n") if l.strip()]
    if not lines:
        return ""
    line = _CONTROL_RE.sub("", _ANSI_RE.sub("", lines[-1]))
    line = "".join(c for c in line if unicodedata.category(c) != "Cf")
    line = " ".join(line.split())
    if len(line) > ACTIVITY_MAX_CHARS:
        line = line[:ACTIVITY_MAX_CHARS - 3].rstrip() + "..."
    return line


class MuseTGError(Exception):
    """User-facing failure; message must never contain token or text."""


# ---------------------------------------------------------------------------
# State (no token, no message text -- safe to inspect)
# ---------------------------------------------------------------------------

@dataclass
class State:
    owner_id: Optional[int] = None
    chat_id: Optional[int] = None
    pane: Optional[str] = None
    paused: bool = True            # fail closed until paired + resumed
    generation: int = 0
    offset: int = 0                # next Telegram update_id to accept
    bot_username: Optional[str] = None
    pairing_hash: Optional[str] = None
    pairing_expires: float = 0.0
    pairing_attempts: int = 0
    status_message_id: Optional[int] = None  # pinned status card; no pane text
    status_chat_id: Optional[int] = None  # chat that card lives in
    # (chat_id, message_id) of pinned cards whose activity-clearing
    # edit has not landed yet (unpair/owner change). Ids only, no
    # pane text; preserved across restart/re-pair until the clear
    # edit succeeds, so a failed edit cannot strand pane text.
    pending_status_clears: list = field(default_factory=list)
    last_startup_notice_at: float = 0.0  # legacy, kept for state compat
    stop_generation: int = 0  # local `stop` request; daemon exits past it
    _base_generation: Optional[int] = field(default=None, repr=False)

    @property
    def paired(self) -> bool:
        return self.owner_id is not None and self.chat_id is not None

    def bump(self) -> None:
        self.generation += 1

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "owner_id": self.owner_id,
            "chat_id": self.chat_id,
            "pane": self.pane,
            "paused": self.paused,
            "generation": self.generation,
            "offset": self.offset,
            "bot_username": self.bot_username,
            "pairing_hash": self.pairing_hash,
            "pairing_expires": self.pairing_expires,
            "pairing_attempts": self.pairing_attempts,
            "status_message_id": self.status_message_id,
            "status_chat_id": self.status_chat_id,
            "pending_status_clears": [
                [chat_id, message_id]
                for chat_id, message_id in self.pending_status_clears],
            "last_startup_notice_at": self.last_startup_notice_at,
            "stop_generation": self.stop_generation,
        }

    @classmethod
    def from_dict(cls, raw: object) -> "State":
        if not isinstance(raw, dict) or raw.get("version") != 1:
            raise MuseTGError("state file has an unknown shape; refusing to guess")
        def opt_int(key: str) -> Optional[int]:
            value = raw.get(key)
            if value is None:
                return None
            if not isinstance(value, int) or isinstance(value, bool):
                raise MuseTGError(f"state field {key} is corrupt")
            return value
        def req_int(key: str) -> int:
            value = opt_int(key)
            if value is None:
                raise MuseTGError(f"state field {key} is missing")
            return value
        def opt_str(key: str) -> Optional[str]:
            value = raw.get(key)
            if value is not None and not isinstance(value, str):
                raise MuseTGError(f"state field {key} is corrupt")
            return value
        paused = raw.get("paused")
        if not isinstance(paused, bool):
            raise MuseTGError("state field paused is corrupt")
        expires = raw.get("pairing_expires", 0.0)
        if not isinstance(expires, (int, float)) or isinstance(expires, bool) \
                or expires != expires or expires in (float("inf"), float("-inf")):
            raise MuseTGError("state field pairing_expires is corrupt")
        notice_at = raw.get("last_startup_notice_at", 0.0)
        if not isinstance(notice_at, (int, float)) \
                or isinstance(notice_at, bool) or notice_at != notice_at \
                or notice_at in (float("inf"), float("-inf")) \
                or notice_at < 0:
            raise MuseTGError(
                "state field last_startup_notice_at is corrupt")
        stop_generation = raw.get("stop_generation", 0)
        if not isinstance(stop_generation, int) \
                or isinstance(stop_generation, bool) or stop_generation < 0:
            raise MuseTGError("state field stop_generation is corrupt")
        for key in ("generation", "offset", "pairing_attempts"):
            if req_int(key) < 0:
                raise MuseTGError(f"state field {key} is corrupt")
        # Absent in pre-status-clear state files: default empty.
        raw_clears = raw.get("pending_status_clears", [])
        if not isinstance(raw_clears, list) or len(raw_clears) > 500:
            raise MuseTGError(
                "state field pending_status_clears is corrupt")
        pending_clears = []
        for entry in raw_clears:
            if not isinstance(entry, (list, tuple)) \
                    or len(entry) != 2 \
                    or any(not isinstance(v, int)
                           or isinstance(v, bool) for v in entry):
                raise MuseTGError(
                    "state field pending_status_clears is corrupt")
            pair = (entry[0], entry[1])
            if pair not in pending_clears:
                pending_clears.append(pair)
        state = cls(
            owner_id=opt_int("owner_id"), chat_id=opt_int("chat_id"),
            pane=opt_str("pane"), paused=paused,
            generation=req_int("generation"), offset=req_int("offset"),
            bot_username=opt_str("bot_username"),
            pairing_hash=opt_str("pairing_hash"),
            pairing_expires=float(expires),
            pairing_attempts=req_int("pairing_attempts"),
            # Absent in pre-UI state files: default None, never required.
            status_message_id=opt_int("status_message_id"),
            status_chat_id=opt_int("status_chat_id"),
            pending_status_clears=pending_clears,
            last_startup_notice_at=float(notice_at),
            stop_generation=stop_generation,
        )
        state._base_generation = state.generation
        return state


def default_home() -> Path:
    override = os.environ.get("MUSE_TG_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".muse-tg"


class FileLock:
    """Non-blocking interprocess lock (msvcrt on Windows, fcntl elsewhere).
    Used for the singleton-daemon guard and short state-save sections."""

    def __init__(self, path: Path):
        self.path = path
        self._fd: Optional[int] = None

    def acquire(self) -> "FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | _O_BINARY, 0o600)
        try:
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise MuseTGError(f"lock {self.path} is held by another process") from exc
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if sys.platform == "win32":
                import msvcrt
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(self._fd)
        self._fd = None

    def __enter__(self) -> "FileLock":
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()


class StateStore:
    """Atomic JSON state. Corrupt state fails closed, never auto-resets:
    silently resetting would let a stranger pair to a fresh daemon."""

    def __init__(self, home: Path):
        self.home = home
        self.path = home / "state.json"

    def load(self) -> State:
        if not self.path.exists():
            return State()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise MuseTGError(
                f"state file {self.path} is unreadable/corrupt ({exc}); "
                "refusing to start. Inspect it, or delete it locally to "
                "reset pairing (that is a deliberate local action).")
        return State.from_dict(raw)

    def save(self, state: State) -> None:
        """Save, refusing to clobber a newer on-disk generation.

        Every writer loads first (recording _base_generation); if the
        file's generation moved since that load, another process (local
        unpair/pause, daemon) changed security state in between and this
        stale copy must not overwrite it. Caller reloads and retries.
        The short lock makes check+replace atomic across processes."""
        self.home.mkdir(parents=True, exist_ok=True)
        # Blocking variant: spin briefly on the save lock only.
        lock = FileLock(self.home / "state.lock")
        deadline = time.time() + 10
        while True:
            try:
                lock.acquire()
                break
            except MuseTGError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        try:
            if self.path.exists() and state._base_generation is not None:
                current = self.load()
                if current.generation != state._base_generation:
                    raise MuseTGError(
                        "state changed in another process (generation "
                        f"{state._base_generation} -> {current.generation}); "
                        "refusing to overwrite it -- reload and retry")
            tmp = self.path.with_name(
                f"state.json.{os.getpid()}.{secrets.token_hex(4)}.tmp")
            data = json.dumps(state.to_dict(), indent=2, sort_keys=True) + "\n"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
            try:
                os.write(fd, data.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
            state._base_generation = state.generation
        finally:
            lock.release()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass  # Windows ACLs govern; DPAPI protects the token itself


# ---------------------------------------------------------------------------
# Hash-only audit log (fail-closed for sends/captures)
# ---------------------------------------------------------------------------

class AuditLog:
    def __init__(self, home: Path):
        self.path = home / "audit.jsonl"

    def record(self, event: str, *, outcome: str, generation: int,
               text: Optional[str] = None, pane: Optional[str] = None,
               user_id: Optional[int] = None,
               message_id: Optional[int] = None,
               count: Optional[int] = None) -> None:
        entry = {
            "ts": _now_iso(), "event": event, "outcome": outcome,
            "generation": generation,
        }
        if count is not None:
            entry["count"] = count
        if text is not None:
            entry["text_sha256"] = _sha256(text)
            entry["text_len"] = len(text)
        if pane is not None:
            entry["pane"] = pane
        if user_id is not None:
            entry["user_sha256"] = _sha256(str(user_id))
        if message_id is not None:
            entry["message_id"] = message_id
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_BINARY, 0o600)
            try:
                os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise MuseTGError(
                f"audit log {self.path} is not writable ({exc.strerror or exc}); "
                "refusing to proceed without an audit record") from exc

    def record_best_effort(self, *args, **kwargs) -> None:
        """For security-reducing actions (pause/kill/unpair/logout):
        persisting the safer state must never be blocked by audit."""
        try:
            self.record(*args, **kwargs)
        except MuseTGError:
            pass

    def tail(self, limit: int = 20) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        out = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"corrupt": True})
        return out


# ---------------------------------------------------------------------------
# Token storage: Windows DPAPI blob, or memory-only prompt elsewhere
# ---------------------------------------------------------------------------

class Protector(Protocol):
    def protect(self, data: bytes) -> bytes: ...
    def unprotect(self, data: bytes) -> bytes: ...


class WindowsDPAPI:
    """CryptProtectData/CryptUnprotectData via ctypes (stdlib only).

    The blob is bound to the current Windows user account; copying the
    file to another machine/user does not decrypt it. App entropy binds
    it to muse-tg so another local app cannot trivially reuse the blob
    through its own DPAPI call without knowing the entropy string --
    defence in depth, not a boundary against same-user malware.
    """

    _ENTROPY = b"muse-tg-token-v1"
    _UI_FORBIDDEN = 0x1

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise MuseTGError(
                "DPAPI token storage is Windows-only. On this platform use "
                "`muse-tg run --token-prompt` (memory only, each start).")
        import ctypes
        from ctypes import wintypes
        self._ctypes = ctypes

        class DataBlob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]
        self._blob = DataBlob
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for name in ("CryptProtectData", "CryptUnprotectData"):
            func = getattr(self._crypt32, name)
            func.restype = wintypes.BOOL
            func.argtypes = [ctypes.POINTER(DataBlob), wintypes.LPCWSTR,
                             ctypes.POINTER(DataBlob), ctypes.c_void_p,
                             ctypes.c_void_p, wintypes.DWORD,
                             ctypes.POINTER(DataBlob)]
        self._kernel32.LocalFree.restype = ctypes.c_void_p
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    def _call(self, func_name: str, data: bytes) -> bytes:
        if not data:
            raise MuseTGError("empty token blob; run `muse-tg login` again")
        ctypes = self._ctypes
        # Keep every buffer alive in a named local for the whole call:
        # a temporary buffer behind a cast is a use-after-free risk, and
        # a corrupted protect produces a blob no decrypt can open.
        in_buf = ctypes.create_string_buffer(data, len(data))
        in_blob = self._blob(len(data),
                             ctypes.cast(in_buf,
                                         ctypes.POINTER(ctypes.c_char)))
        entropy_buf = ctypes.create_string_buffer(self._ENTROPY, len(self._ENTROPY))
        entropy = self._blob(len(self._ENTROPY),
                             ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_char)))
        desc_buf = ctypes.create_unicode_buffer("muse-tg bot token")
        out_blob = self._blob()
        func = getattr(self._crypt32, func_name)
        if func_name == "CryptProtectData":
            ok = func(ctypes.byref(in_blob),
                      ctypes.c_wchar_p(ctypes.addressof(desc_buf)),
                      ctypes.byref(entropy), None, None,
                      self._UI_FORBIDDEN, ctypes.byref(out_blob))
        else:
            ok = func(ctypes.byref(in_blob), None, ctypes.byref(entropy),
                      None, None, self._UI_FORBIDDEN, ctypes.byref(out_blob))
        if not ok:
            err = ctypes.get_last_error()
            raise MuseTGError(
                f"{func_name} failed (Windows error {err}); "
                "token not stored/read")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            self._kernel32.LocalFree(out_blob.pbData)

    def protect(self, data: bytes) -> bytes:
        return self._call("CryptProtectData", data)

    def unprotect(self, data: bytes) -> bytes:
        return self._call("CryptUnprotectData", data)


class TokenStore:
    def __init__(self, home: Path, protector: Optional[Protector] = None):
        self.path = home / "token.dpapi"
        self._protector = protector

    def _get_protector(self) -> Protector:
        if self._protector is None:
            self._protector = WindowsDPAPI()
        return self._protector

    @property
    def stored(self) -> bool:
        return self.path.exists()

    def save(self, token: str) -> None:
        if not _TOKEN_RE.match(token or ""):
            raise MuseTGError("that does not look like a BotFather token; not stored")
        protector = self._get_protector()
        blob = protector.protect(token.encode("utf-8"))
        # Verify before storing: a blob this same protector cannot open
        # must fail here, at login, not later at daemon start. The
        # existing stored token (if any) stays untouched on failure.
        try:
            roundtrip = protector.unprotect(blob)
        except MuseTGError as exc:
            raise MuseTGError(
                "DPAPI verify failed; token not stored. "
                "Run `muse-tg login` again in a fresh Terminal.") from exc
        if roundtrip != token.encode("utf-8"):
            raise MuseTGError(
                "DPAPI verify mismatch; token not stored. "
                "Run `muse-tg login` again in a fresh Terminal.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(
            f"token.dpapi.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
        try:
            view = memoryview(blob)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write storing token blob")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        # Read the tmp file back before replacing: the bytes on disk,
        # not just the in-memory blob, must decrypt to the token.
        # (Text-mode CRLF translation once corrupted this write.)
        try:
            on_disk = tmp.read_bytes()
            if on_disk != blob or \
                    protector.unprotect(on_disk) != token.encode("utf-8"):
                raise MuseTGError(
                    "DPAPI verify failed on disk; token not stored. "
                    "Run `muse-tg login` again in a fresh Terminal.")
        except MuseTGError:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, self.path)

    def load(self) -> str:
        if not self.stored:
            raise MuseTGError("no stored token; run `muse-tg login` first")
        try:
            token = self._get_protector().unprotect(
                self.path.read_bytes()).decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise MuseTGError(
                "stored token is unreadable; run `muse-tg login` again") from exc
        if not _TOKEN_RE.match(token):
            raise MuseTGError("stored token is corrupt; run `muse-tg login` again")
        return token

    def clear(self) -> None:
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------------------
# Telegram Bot API client (long polling; token never logged)
# ---------------------------------------------------------------------------

class TelegramError(MuseTGError):
    def __init__(self, message: str, code: Optional[int] = None,
                 retry_after: Optional[float] = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class TelegramClient:
    """Minimal Bot API client. The token lives in the request URL path,
    so URLs are never included in errors or logs."""

    def __init__(self, token: str,
                 opener: Callable[..., object] = urllib.request.urlopen):
        if not _TOKEN_RE.match(token or ""):
            raise MuseTGError("invalid bot token format")
        self._token = token
        self._opener = opener

    def _call(self, method: str, payload: dict, timeout: float = 15.0):
        url = f"https://api.telegram.org/bot{self._token}/{method}"
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with self._opener(request, timeout=timeout) as response:  # type: ignore[operator]
                body = response.read()  # type: ignore[attr-defined]
        except urllib.error.HTTPError as exc:
            detail, retry_after = "", None
            try:
                parsed = json.loads(exc.read().decode("utf-8", "replace"))
                detail = str(parsed.get("description", ""))[:200]
                params = parsed.get("parameters") or {}
                if isinstance(params.get("retry_after"), (int, float)):
                    retry_after = float(params["retry_after"])
            except Exception:
                pass
            raise TelegramError(
                f"Telegram {method} failed: HTTP {exc.code} {detail}".strip(),
                code=exc.code, retry_after=retry_after) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MuseTGError(
                f"Telegram {method} unreachable ({type(exc).__name__})") from None
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise MuseTGError(f"Telegram {method} returned non-JSON") from None
        if not isinstance(parsed, dict) or not parsed.get("ok"):
            description = ""
            if isinstance(parsed, dict):
                description = str(parsed.get("description", ""))[:200]
            code = parsed.get("error_code") if isinstance(parsed, dict) else None
            raise TelegramError(f"Telegram {method} failed: {description}".strip(),
                                code=code if isinstance(code, int) else None)
        return parsed.get("result")

    def get_me(self) -> dict:
        result = self._call("getMe", {})
        if not isinstance(result, dict) or not result.get("username"):
            raise MuseTGError("getMe returned an unexpected shape")
        return result

    def delete_webhook_drop_pending(self) -> None:
        """Long polling needs no webhook; dropping pending updates at
        startup means messages queued while offline never execute."""
        self._call("deleteWebhook", {"drop_pending_updates": True})

    def get_updates(self, offset: int, timeout: int = 30,
                    limit: int = 100) -> list[dict]:
        # Telegram confirms (acks) an update only once getUpdates is
        # called with an offset higher than its update_id, so offset=0
        # peeks at the pending queue without acking anything in it.
        # limit is capped at 100 by the Bot API.
        result = self._call("getUpdates", {
            "offset": offset, "timeout": timeout, "limit": limit,
            "allowed_updates": ["message", "callback_query"],
        }, timeout=timeout + 15)
        if not isinstance(result, list):
            raise MuseTGError("getUpdates returned an unexpected shape")
        return [u for u in result if isinstance(u, dict)]

    @staticmethod
    def _markup(rows: Optional[list[list[tuple[str, str]]]]) -> Optional[dict]:
        if not rows:
            return None
        return {"inline_keyboard": [[
            {"text": label, "callback_data": data} for label, data in row
        ] for row in rows]}

    def send_message(self, chat_id: int, text: str,
                     buttons: Optional[list[tuple[str, str]]] = None,
                     *, parse_mode: Optional[str] = None,
                     button_rows: Optional[list[list[tuple[str, str]]]] = None,
                     disable_notification: bool = False) -> Optional[int]:
        """Send; returns Telegram message_id (None if shape unexpected)."""
        payload: dict = {
            "chat_id": chat_id, "text": _truncate_utf16(text, 4096),
            "link_preview_options": {"is_disabled": True},
            "disable_notification": disable_notification,
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        markup = self._markup(button_rows or ([buttons] if buttons else None))
        if markup:
            payload["reply_markup"] = markup
        result = self._call("sendMessage", payload)
        if isinstance(result, dict) and isinstance(result.get("message_id"), int):
            return result["message_id"]
        return None

    def send_card(self, chat_id: int, card: "ui.Card") -> Optional[int]:
        return self.send_message(
            chat_id, card.text, parse_mode="HTML",
            button_rows=card.buttons,
            disable_notification=not card.notify)

    def edit_message(self, chat_id: int, message_id: int, text: str,
                     *, parse_mode: Optional[str] = None,
                     button_rows: Optional[list[list[tuple[str, str]]]] = None,
                     ) -> None:
        payload: dict = {
            "chat_id": chat_id, "message_id": message_id,
            "text": _truncate_utf16(text, 4096),
            "link_preview_options": {"is_disabled": True},
            # Empty keyboard removes buttons on terminal-state edits.
            "reply_markup": self._markup(button_rows) or {"inline_keyboard": []},
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        self._call("editMessageText", payload)

    def edit_card(self, chat_id: int, message_id: int, card: "ui.Card") -> None:
        self.edit_message(chat_id, message_id, card.text,
                          parse_mode="HTML", button_rows=card.buttons)

    def pin_message(self, chat_id: int, message_id: int) -> None:
        self._call("pinChatMessage", {
            "chat_id": chat_id, "message_id": message_id,
            "disable_notification": True})

    def answer_callback(self, callback_id: str, text: str) -> None:
        self._call("answerCallbackQuery",
                   {"callback_query_id": callback_id, "text": text[:200]})


# ---------------------------------------------------------------------------
# Bridge adapter (muse-rex-bridge does the guarding + its own audit)
# ---------------------------------------------------------------------------

class Bridge(Protocol):
    def capture(self, pane: str) -> str: ...
    def send(self, pane: str, text: str) -> None: ...


class RexBridge:
    """Adapter over muse-rex-bridge's RexClient. ``approved=True`` is
    passed only after the owner's Telegram Approve tap; the bridge
    still re-validates target/text and writes its hash-only audit."""

    def __init__(self, rex_bin: Optional[str] = None,
                 server: Optional[str] = None):
        try:
            import muse_rex
        except ImportError as exc:
            raise MuseTGError(
                "muse-rex-bridge is not installed; "
                "`pip install muse-rex-bridge` first") from exc
        if rex_bin is None:
            windows_default = Path(r"C:\Program Files\Rex Server\rex.exe")
            rex_bin = str(windows_default) if windows_default.exists() else "rex"
        self._client = muse_rex.RexClient(
            rex_bin=rex_bin, server=server,
            audit_log=muse_rex.default_audit_log_path())

    def capture(self, pane: str) -> str:
        # Bridge 0.10.0+: server-side tail matching the raw-tail card
        # size, instead of fetching the whole screen client-side.
        return self._client.capture(pane, tail=ui.RAW_TAIL_DEFAULT)

    def send(self, pane: str, text: str) -> None:
        self._client.send(pane, text, approved=True)

    def doctor(self) -> dict:
        return self._client.doctor()

    def sessions(self) -> list:
        return self._client.sessions()


class MockBridge:
    """Canned pane for demos/tests; records sends instead of typing."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.screen = ("$ opencode\nagent: 142 tests passed, 2 failed.\n"
                       "Fix the failing tests, or revert? [y/n]\n")

    def capture(self, pane: str) -> str:
        return self.screen

    def send(self, pane: str, text: str) -> None:
        self.sent.append((pane, text))

    def doctor(self) -> dict:
        return {"ok": True, "version": "mock", "error": None}

    def sessions(self) -> list:
        return [{"session_id": "session:mock-scratch",
                 "label": "mock-scratch"}]


# ---------------------------------------------------------------------------
# Daemon core (pure update handling; transport injected for tests)
# ---------------------------------------------------------------------------

@dataclass
class AutoReplyWatch:
    """One post-send watch. Persisted in watch.json with no pane/message text so a relay restart resumes or reports it; pause/kill/
    unpair/new send cancels. Fires at most one result card (cleared
    before sending). The stitched transcript is memory-only: it is
    pane text and is never written to disk, so a resumed watch
    labels its result truncated."""
    pane: str
    chat_id: int
    owner_id: int
    generation: int
    baseline_hash: str
    started: float
    deadline: float
    next_poll: float
    last_hash: str = ""
    stable: int = 0
    changed: bool = False
    transcript: list = field(default_factory=list)
    transcript_truncated: bool = False
    transcript_gap: bool = False
    # Transcript seeded with the pre-send baseline screen: that
    # baseline scrolling off on the first new output is not a gap.
    transcript_seeded: bool = False
    # Baseline capture failed at send time: first poll re-baselines
    # instead of firing on a pre-existing done/waiting screen.
    needs_rebaseline: bool = False
    # Status-indicator evidence, MEMORY-ONLY like the transcript:
    # last observed screen change + last activity line. Never written
    # to watch.json (no pane text at rest); a resumed watch honestly
    # reports the change time as unknown until it observes one.
    # change_time_known=False means last_change_at is only the first
    # post-resume observation (an upper bound), so "no change for X"
    # stays true but "changed X ago" must not be claimed.
    last_change_at: Optional[float] = None
    change_time_known: bool = True
    last_activity: str = ""
    last_activity_at: float = 0.0
    # False when the activity line was first observed after a
    # restart / Keep waiting: its real age is unknown and status
    # must say so instead of claiming "0s ago".
    activity_age_known: bool = True
    # Set on a watch restored from disk or resumed via Keep
    # waiting, cleared by its first poll observation. That first
    # screen may differ because output changed while the relay
    # was down / the watch was timed out -- not just now.
    first_observation_pending: bool = False
    changed_while_down: bool = False
    resume_reason: str = ""  # restart | keep_waiting


@dataclass
class PendingWaitingAnswer:
    """One tappable waiting-prompt answer. Memory-only, single-use,
    bound to nonce + exact screen hash + choices hash + pane +
    generation + owner/chat + 5-minute expiry. The tap IS the
    approval; the screen is re-captured and hash-checked immediately
    before typing so a stale card can never answer a new prompt."""
    nonce: str
    choices: tuple
    choices_hash: str
    screen_hash: str
    pane: str
    generation: int
    owner_id: int
    chat_id: int
    expires: float
    message_id: Optional[int] = None


@dataclass
class PendingApproval:
    nonce: str
    text: str
    text_hash: str
    pane: str
    generation: int
    expires: float
    # Destination state shown on the card, and the foreground kind
    # the owner was warned about when an override was armed. An
    # override tap only sends into that same kind (or an agent UI).
    foreground_kind: str = "unknown"
    foreground_label: str = "unknown"
    override_warned_kind: Optional[str] = None
    override_warned_label: str = ""


HELP_TEXT = (
    "muse-tg commands:\n"
    "/status - pairing, pane, agent/watch/foreground state\n"
    "/capture - show the pane screen\n"
    "/pause - block typing (invalidates pending approval)\n"
    "/resume - allow typing again\n"
    "/kill - stop the daemon, stay paused after restart\n"
    "/unpair yes - revoke this Telegram account\n"
    "Any other text becomes a pending approval: nothing is typed "
    "until you tap Approve. Use /send <text> to type agent "
    "slash-commands like /compact."
)


class _StatusTransport:
    """Adapts TelegramClient to the UI layer's Transport protocol."""

    def __init__(self, telegram: TelegramClient):
        self._telegram = telegram

    def send(self, chat_id: int, card: ui.Card) -> int:
        message_id = self._telegram.send_card(chat_id, card)
        if message_id is None:
            raise MuseTGError("sendMessage returned no message_id")
        return message_id

    def edit(self, chat_id: int, message_id: int, card: ui.Card) -> None:
        self._telegram.edit_card(chat_id, message_id, card)

    def pin(self, chat_id: int, message_id: int) -> None:
        self._telegram.pin_message(chat_id, message_id)

    def answer_callback(self, callback_id: str, text: str) -> None:
        self._telegram.answer_callback(callback_id, text)


class Daemon:
    def __init__(self, store: StateStore, audit: AuditLog,
                 telegram: TelegramClient, bridge: Bridge,
                 clock: Callable[[], float] = time.time,
                 token_path: Optional[Path] = None,
                 sleeper: Callable[[float], None] = time.sleep):
        self.store = store
        self.audit = audit
        self.telegram = telegram
        self.bridge = bridge
        self.clock = clock
        self.sleeper = sleeper
        self.token_path = token_path
        # In-memory only, reset at startup after drop-pending: Telegram
        # may randomize update ids after a week idle, so a persisted
        # offset can make the bot permanently deaf. Replay across
        # restarts is covered by drop-pending + message freshness +
        # memory-only pending approvals.
        self.offset = 0
        self.pending: Optional[PendingApproval] = None
        self._last_capture = 0.0
        self._last_refused_audit = 0.0
        # UI layer state (presentation only; pending binding above is
        # authoritative). Cards are memory-only like pending approvals.
        self._approval_card: Optional[ui.ApprovalCard] = None
        self._approval_message_id: Optional[int] = None
        # nonce -> (card, message_id, expiry, generation, pane)
        self._result_cards: dict[str, tuple] = {}
        self._watch_persist_failed = False
        self._status_mgr: Optional[ui.StatusCardManager] = None
        self._agent_label = "agent"  # manual label (spec section 8 default)
        self._auto_reply: Optional[AutoReplyWatch] = None
        # Retained after a timeout card so Keep waiting can resume.
        self._auto_reply_resume: Optional[AutoReplyWatch] = None
        self._waiting_answer: Optional[PendingWaitingAnswer] = None
        # Status detail (derived labels only, never pane text):
        # last foreground check and last result outcome/time, so
        # /status answers busy vs idle vs done without a capture.
        self._last_foreground: Optional[ui.ForegroundInfo] = None
        self._last_foreground_at: float = 0.0
        self._last_pane_class: str = ""
        self._last_result: Optional[tuple[str, float]] = None
        self._evidence_pane: str = ""  # pane evidence was observed on
        # Last activity line copied from a finished watch, shown with
        # its age so it never reads as current. Memory-only, cleared
        # on cancel/pause/new watch. Plus pinned-card refresh state:
        # headline category last rendered + last refresh time, so
        # ages tick at most every STATUS_REFRESH_SECONDS while a
        # watch runs and state changes refresh immediately.
        self._last_activity: str = ""
        self._last_activity_at: float = 0.0
        self._last_activity_age_known: bool = True
        self._last_activity_expires_at: float = 0.0
        self._status_category: str = ""
        self._status_refreshed_at: float = 0.0
        # Failed status edits are retried with backoff, never
        # single-shot: a 429 on the activity-expiry or unpair-clear
        # edit must not strand pane text in the pinned card.
        # Clear retries are also persisted (ids only, in state) so
        # they survive restart and re-pair; refresh retries render
        # fresh state each attempt and startup refresh covers a
        # restart. (chat_id, message_id) -> retry record.
        self._status_clear_retries: dict[tuple, dict] = {}
        self._status_refresh_retry_at: float = 0.0
        self._status_refresh_backoff: float = \
            STATUS_RETRY_INITIAL_SECONDS
        # Last state this daemon observed, so local CLI changes
        # (pause/unpair/set-pane in another terminal) are noticed
        # on the next poll cycle and the pinned card/activity are
        # cleared or refreshed instead of going stale indefinitely.
        self._last_seen_state: Optional[tuple] = None
        # Owner updates found queued at startup and dropped unexecuted
        # (see _drop_pending_with_retry). startup_reconcile turns a
        # nonzero count into one ping; zero/unknown stays silent.
        # Counts only, never message text.
        self._dropped_messages = 0
        self._dropped_taps = 0
        self._dropped_floor = False   # count is a lower bound ("at least")
        self._dropped_peek_known = False
        self._dropped_owner_id: Optional[int] = None
        self._dropped_chat_id: Optional[int] = None
        try:
            self._last_seen_state = self._state_snapshot(store.load())
        except Exception:
            pass  # corrupt state fails closed elsewhere

    # -- helpers ---------------------------------------------------------

    def _reply(self, chat_id: int, text: str,
               buttons: Optional[list[tuple[str, str]]] = None) -> None:
        self.telegram.send_message(chat_id, text, buttons)

    # -- UI cards (best-effort presentation; never gate typing) ---------

    def _send_card(self, chat_id: int, card: ui.Card) -> Optional[int]:
        send = getattr(self.telegram, "send_card", None)
        if send is None:
            return None
        return send(chat_id, card)

    def _edit_card_best_effort(self, chat_id: int,
                               message_id: Optional[int],
                               card: ui.Card) -> bool:
        if message_id is None:
            return False
        try:
            self.telegram.edit_card(chat_id, message_id, card)
            return True
        except Exception:
            return False  # caller falls back to a plain message

    def _resolve_approval_card(self, chat_id: int, outcome: str,
                               label: str = "") -> bool:
        """Edit approval card to terminal state. True if edit landed."""
        card, message_id = self._approval_card, self._approval_message_id
        self._approval_card = self._approval_message_id = None
        if card is None:
            return False
        card.resolve(outcome, label)
        return self._edit_card_best_effort(chat_id, message_id, card.render())

    # -- foreground / status detail --------------------------------------

    def _capture_foreground(self, pane: str, *, force: bool = False,
                            ) -> tuple[Optional[str], str,
                                       ui.ForegroundInfo]:
        """Capture pane and classify destination. Returns
        (screen or None on failure, cleaned, info). Failure is
        unknown, never assumed agent. Status-refresh captures are
        throttled; send-path checks pass force=True."""
        now = self.clock()
        if (not force and self._last_foreground is not None
                and self._evidence_pane == pane
                and now - self._last_foreground_at
                < FOREGROUND_CAPTURE_MIN_INTERVAL):
            return None, "", self._last_foreground
        try:
            screen = self.bridge.capture(pane)
        except Exception:
            info = ui.ForegroundInfo("unknown", "unknown")
            self._last_foreground, self._last_foreground_at = info, now
            self._evidence_pane = pane
            return None, "", info
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        info = self._record_pane_evidence(pane, cleaned, now)
        return screen, cleaned, info

    def _record_pane_evidence(self, pane: str, cleaned: str,
                              at: Optional[float] = None,
                              ) -> ui.ForegroundInfo:
        info = ui.classify_foreground(cleaned)
        self._last_foreground = info
        self._last_foreground_at = self.clock() if at is None else at
        self._last_pane_class = ui.classify_pane(cleaned)
        self._evidence_pane = pane
        return info

    @staticmethod
    def _watch_matches_state(watch: Optional[AutoReplyWatch],
                             state: State) -> bool:
        return watch is not None and state.paired \
            and watch.owner_id == state.owner_id \
            and watch.chat_id == state.chat_id \
            and watch.pane == state.pane \
            and watch.generation == state.generation

    @staticmethod
    def _hhmm(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime(
            "%H:%M UTC")

    def _stale_foreground_suffix(self, now: float) -> str:
        """Idle/busy headlines rest on the last foreground check;
        an old check must not read as current truth."""
        if self._last_foreground_at and \
                now - self._last_foreground_at \
                > STATUS_FOREGROUND_STALE_SECONDS:
            return (f" (checked "
                    f"{self._hhmm(self._last_foreground_at)} "
                    "\u2014 may be stale)")
        return ""

    def _clear_activity(self) -> None:
        self._last_activity, self._last_activity_at = "", 0.0
        self._last_activity_age_known = True
        self._last_activity_expires_at = 0.0

    def _clear_pane_evidence(self) -> None:
        """Drop foreground/pane-class/last-result evidence. It was
        observed on a specific pane for a specific owner; after a
        pane or owner/chat change it must never headline the new
        pane/owner (e.g. "Idle at PowerShell" on an unchecked
        pane). Next status capture re-observes from scratch."""
        self._last_foreground = None
        self._last_foreground_at = 0.0
        self._last_pane_class = ""
        self._last_result = None
        self._evidence_pane = ""
        self._clear_activity()

    def _current_activity(self, state: Optional[State] = None,
                          ) -> tuple[str, float, bool]:
        """(line, at, age_known) the status would disclose now.

        Finished-watch activity expires after
        STATUS_ACTIVITY_TTL_SECONDS so pane text does not sit in
        the pinned card indefinitely; expiry clears it here and
        _maybe_refresh_status edits the card to match."""
        now = self.clock()
        if self._auto_reply is not None and \
                self._auto_reply.last_activity and \
                (state is None
                 or self._watch_matches_state(self._auto_reply, state)):
            watch = self._auto_reply
            return (watch.last_activity, watch.last_activity_at,
                    watch.activity_age_known)
        if state is not None and self._evidence_pane != state.pane:
            return "", 0.0, True
        if self._waiting_answer is not None or \
                self._last_result is not None:
            if self._last_activity and self._last_activity_expires_at \
                    and now > self._last_activity_expires_at:
                self._clear_activity()
                return "", 0.0, True
            return (self._last_activity, self._last_activity_at,
                    self._last_activity_age_known)
        return "", 0.0, True

    def _audit_activity_disclosure(self, state: State,
                                   activity: str) -> bool:
        """Audit-before-disclosure for the activity line, like
        /capture and result cards: hash-only record, fail-closed.
        False means the caller must render status WITHOUT the
        activity line (the headline itself is labels only and
        still answers)."""
        if not activity:
            return True
        try:
            self.audit.record(
                "status_activity", outcome="disclosed",
                generation=state.generation, pane=state.pane,
                text=activity)
            return True
        except MuseTGError:
            return False

    def _status_lines(self, state: State, *,
                      include_activity: bool = True,
                      ) -> tuple[str, list[str]]:
        """(category, lines): one human headline first, evidence under
        it. Honest by construction: "working" requires an observed
        screen change, "quiet" is no observed change for
        STATUS_QUIET_SECONDS, and a watch with no output yet says so
        instead of claiming the agent is thinking. Category is the
        headline kind without ages, for refresh-on-change checks."""
        now = self.clock()
        lines: list[str] = []
        # Evidence/watch bindings are only honoured while they
        # still match current state: a set-pane/owner change that
        # lands before the next poll/reconcile must not headline
        # the new pane/owner from the old one's observations.
        evidence_ok = self._evidence_pane == state.pane
        foreground = self._last_foreground if evidence_ok else None
        pane_class = self._last_pane_class if evidence_ok else ""
        last_result = self._last_result if evidence_ok else None
        watch_active = self._auto_reply if \
            self._watch_matches_state(self._auto_reply, state) else None
        watch_resume = self._auto_reply_resume if \
            self._watch_matches_state(
                self._auto_reply_resume, state) else None
        waiting = self._waiting_answer if (
            self._waiting_answer is not None
            and self._waiting_answer.pane == state.pane
            and self._waiting_answer.generation == state.generation
            and self._waiting_answer.owner_id == state.owner_id
            and self._waiting_answer.chat_id == state.chat_id) else None
        pending = self.pending if (
            self.pending is not None
            and self.pending.pane == state.pane
            and self.pending.generation == state.generation) else None
        if not state.paired:
            category = "unpaired"
            lines.append("\u26aa Not paired")
        elif state.paused:
            category = "paused"
            lines.append("\u23f8 Paused \u2014 typing blocked")
            if watch_active is not None:
                lines.append("Watch: active but paused; it will be "
                             "cancelled, not resumed")
        elif waiting is not None:
            category = "waiting"
            lines.append("\U0001f534 Waiting for your answer")
        elif watch_active is not None:
            watch = watch_active
            elapsed = format_duration(now - watch.started)
            if watch.last_change_at is None and not watch.changed:
                if now - watch.started >= STATUS_QUIET_SECONDS:
                    category = "quiet"
                    lines.append(
                        f"\U0001f7e0 Quiet \u2014 no output yet for "
                        f"{elapsed} \u00b7 elapsed {elapsed}")
                    lines.append("Thinking or stuck \u2014 "
                                 "/capture to check")
                else:
                    category = "working"
                    lines.append(
                        f"\U0001f7e1 Working \u2014 waiting for first "
                        f"output \u00b7 elapsed {elapsed}")
            elif watch.last_change_at is None:
                # Resumed/kept-waiting before any new poll observed.
                category = "working"
                lines.append(
                    f"\U0001f7e1 Working \u2014 watch resumed, "
                    f"waiting for new output \u00b7 elapsed {elapsed}")
            else:
                quiet_for = now - watch.last_change_at
                if quiet_for >= STATUS_QUIET_SECONDS:
                    category = "quiet"
                    lines.append(
                        f"\U0001f7e0 Quiet \u2014 no output change "
                        f"for {format_duration(quiet_for)} "
                        f"\u00b7 elapsed {elapsed}")
                    lines.append("Thinking or stuck \u2014 "
                                 "/capture to check")
                elif watch.change_time_known:
                    category = "working"
                    lines.append(
                        f"\U0001f7e1 Working \u2014 output changed "
                        f"{format_duration(quiet_for)} ago "
                        f"\u00b7 elapsed {elapsed}")
                elif watch.changed_while_down:
                    category = "working"
                    when = ("while watch was timed out"
                            if watch.resume_reason == "keep_waiting"
                            else "while relay was down")
                    lines.append(
                        f"\U0001f7e1 Working \u2014 output changed "
                        f"{when} \u00b7 elapsed {elapsed}")
                else:
                    category = "working"
                    lines.append(
                        f"\U0001f7e1 Working \u2014 watch resumed, "
                        f"no new output yet \u00b7 elapsed {elapsed}")
        elif watch_resume is not None:
            category = "timeout"
            watch = watch_resume
            lines.append(
                "\U0001f7e0 Still working at last check \u2014 watch "
                f"timed out \u00b7 elapsed "
                f"{format_duration(now - watch.started)}")
            lines.append("Tap Keep waiting on the result card to "
                         "resume watching")
        elif pending is not None and now <= pending.expires:
            # Header already renders WAITING for a live approval;
            # the headline must agree instead of claiming idle.
            category = "approval-pending"
            lines.append("\U0001f7e0 Approval pending \u2014 tap "
                         "Approve or Deny on the approval card")
        elif foreground is not None \
                and foreground.kind == "shell" \
                and foreground.detail == "partial":
            # Half-typed command at the prompt: typed text would
            # append to it. Never headline this idle/safe.
            category = "shell-partial"
            lines.append(
                f"\U0001f7e0 {foreground.label} prompt "
                "has partial input \u2014 sends would append to it"
                + self._stale_foreground_suffix(now))
        elif foreground is not None \
                and foreground.kind == "shell":
            category = "idle-shell"
            lines.append(
                f"\U0001f7e2 Idle at {foreground.label} "
                "\u2014 safe to send a command"
                + self._stale_foreground_suffix(now))
        elif foreground is not None \
                and foreground.kind == "agent" \
                and foreground.detail == "waiting":
            category = "waiting-screen"
            lines.append(
                "\U0001f534 Waiting prompt on screen \u2014 "
                "/capture to answer"
                + self._stale_foreground_suffix(now))
        elif foreground is not None \
                and foreground.kind == "agent" \
                and foreground.detail == "busy":
            category = "agent-busy"
            lines.append(
                "\U0001f7e1 Agent busy \u2014 interrupt hint on "
                "screen, no watch"
                + self._stale_foreground_suffix(now))
        elif foreground is not None \
                and foreground.kind == "agent":
            category = "idle-agent"
            lines.append("\U0001f7e2 Idle \u2014 agent UI ready"
                         + self._stale_foreground_suffix(now))
        elif pane_class == "working":
            # Below shell/agent: those foregrounds are stronger
            # evidence than the pane heuristic (an agent input box
            # also classifies as pane "working").
            category = "busy"
            lines.append(
                f"\U0001f7e1 Busy \u2014 pane showed working at "
                f"{self._hhmm(self._last_foreground_at)}, no watch")
        elif foreground is not None:
            category = "idle-unknown"
            lines.append("\u26aa Foreground unknown \u2014 prose "
                         "sends will ask first"
                         + self._stale_foreground_suffix(now))
        else:
            category = "unchecked"
            lines.append("\u26aa Foreground not checked yet")
        # Evidence lines.
        if foreground is not None:
            info = foreground
            checked = self._hhmm(self._last_foreground_at)
            if info.kind == "agent" and info.detail == "busy":
                label = "agent UI (busy \u2014 interrupt hint)"
            elif info.kind == "agent" and info.detail == "waiting":
                label = "agent UI (waiting prompt)"
            elif info.kind == "agent":
                label = "agent UI"
            elif info.kind == "shell" and info.detail == "partial":
                label = f"{info.label} (partial input typed)"
            elif info.kind == "shell":
                label = info.label
            elif watch_active is not None:
                # Display label only: safety kind stays "unknown"
                # and prose still needs the explicit override.
                label = ("program running, no prompt "
                         "(prose sends blocked)")
            else:
                label = "unknown (prose sends will ask first)"
            lines.append(f"Foreground: {label} (checked {checked})")
        else:
            lines.append("Foreground: not checked yet")
        activity, activity_at, age_known = \
            self._current_activity(state)
        if activity and include_activity:
            if age_known:
                lines.append(
                    f"Last activity "
                    f"({format_duration(now - activity_at)} ago): "
                    f"{activity}")
            else:
                lines.append(
                    f"Last activity (age unknown): {activity}")
        if last_result is not None and watch_active is None:
            outcome, at = last_result
            lines.append(
                f"Last result: {outcome} at {self._hhmm(at)} "
                f"({format_duration(now - at)} ago)")
        if pending is not None:
            lines.append("Pending approval: yes"
                         if now <= pending.expires
                         else "Pending approval: expired")
        if self._watch_persist_failed:
            lines.append("Watch persistence: FAILED (restart may "
                         "lose the watch)")
        return category, lines

    def _status_detail_lines(self, state: State, *,
                             include_activity: bool = True,
                             ) -> list[str]:
        return self._status_lines(
            state, include_activity=include_activity)[1]

    def _status_card(self, state: State, *,
                     include_activity: bool = True,
                     ) -> tuple[str, ui.Card]:
        """(category, card). Header coarse state derives from the
        headline category so the two can never contradict (unknown
        foreground is not green idle). Pure render: refresh
        bookkeeping is stamped by _show_status only after the
        edit actually lands, so a failed edit retries."""
        category, lines = self._status_lines(
            state, include_activity=include_activity)
        if state.paused or category == "paused":
            pane_state = ui.PaneState.PAUSED
        elif category in ("waiting", "waiting-screen",
                          "approval-pending"):
            pane_state = ui.PaneState.WAITING
        elif category in ("working", "busy", "agent-busy"):
            pane_state = ui.PaneState.WORKING
        elif category in ("quiet", "timeout", "shell-partial"):
            pane_state = ui.PaneState.ATTENTION
        elif category in ("idle-shell", "idle-agent"):
            pane_state = ui.PaneState.IDLE
        else:  # idle-unknown, unchecked, unpaired
            pane_state = ui.PaneState.UNKNOWN
        return category, ui.render_status_card(
            pane_label=state.pane or "(no pane)",
            agent_label=self._agent_label, state=pane_state,
            updated_label=datetime.fromtimestamp(
                self.clock(), timezone.utc).strftime("%H:%M UTC"),
            paused=state.paused,
            generation=state.generation,
            detail_lines=tuple(lines))

    # -- status-card bookkeeping / retry -------------------------------

    def _persist_status_bookkeeping(self, mutator) -> bool:
        """Reload-modify-save status ids/pending clears only.
        Retries once on a concurrent generation bump. Best-effort:
        memory retry state still applies if this fails."""
        for _attempt in range(2):
            try:
                fresh = self.store.load()
                mutator(fresh)
                self.store.save(fresh)
                return True
            except Exception:
                continue
        return False

    def _schedule_clear_retry(self, chat_id: int, message_id: int,
                              pane_label: Optional[str], reason: str,
                              *, delay: float) -> None:
        self._status_clear_retries[(chat_id, message_id)] = {
            "pane": pane_label, "reason": reason,
            "next_at": self.clock() + delay,
            "backoff": min(delay * 2, STATUS_RETRY_MAX_SECONDS)
            if delay else STATUS_RETRY_INITIAL_SECONDS,
        }

    def _add_pending_clear_persisted(self, chat_id: int,
                                     message_id: int) -> None:
        def mutate(fresh: State) -> None:
            pair = (chat_id, message_id)
            if pair not in fresh.pending_status_clears:
                fresh.pending_status_clears.append(pair)
                del fresh.pending_status_clears[:-500]
            # The card is no longer the current status card: its
            # ids must never be adopted by a later pairing.
            if fresh.status_message_id == message_id and \
                    fresh.status_chat_id in (None, chat_id):
                fresh.status_message_id = None
                fresh.status_chat_id = None
        self._persist_status_bookkeeping(mutate)

    def _remove_pending_clear_persisted(self, chat_id: int,
                                        message_id: int) -> None:
        def mutate(fresh: State) -> None:
            pair = (chat_id, message_id)
            if pair in fresh.pending_status_clears:
                fresh.pending_status_clears.remove(pair)
        self._persist_status_bookkeeping(mutate)

    def _attempt_clear_edit(self, chat_id: int, message_id: int,
                            pane_label: Optional[str],
                            reason: str) -> bool:
        card = ui.render_status_card(
            pane_label=pane_label or "(no pane)",
            agent_label=self._agent_label,
            state=ui.PaneState.UNKNOWN,
            updated_label=datetime.fromtimestamp(
                self.clock(), timezone.utc).strftime("%H:%M UTC"),
            paused=True, generation=None, detail_lines=(reason,))
        try:
            if self._status_mgr is not None and \
                    self._status_mgr.chat_id == chat_id and \
                    self._status_mgr.message_id == message_id:
                # No recreate: a deleted card is already clear,
                # and a terminal card must not be re-sent into
                # an unpaired/previous-owner chat.
                self._status_mgr.show(card, force=True,
                                      recreate_if_missing=False)
            else:
                self.telegram.edit_card(chat_id, message_id, card)
            return True
        except Exception as exc:
            # Card already deleted (pin/edit not-found): nothing
            # is pinned, so the clear has landed — retrying the
            # dead id would loop forever.
            return ui.is_missing_message_error(exc)

    def _clear_status_card(self, chat_id: Optional[int],
                           message_id: Optional[int],
                           pane_label: Optional[str],
                           reason: str) -> bool:
        """Edit the pinned card to a terminal, activity-free state
        (unpair/owner change) so pane text and live-looking
        buttons do not stay pinned. Buttons render stale
        (generation=None). NOT single-shot: a failed edit is
        persisted (ids only) and retried with backoff by
        _process_status_retries, across restart and re-pair.
        Returns True when the clear landed (or no card exists)."""
        if chat_id is None or message_id is None:
            if self._status_mgr is not None and \
                    (chat_id is None
                     or self._status_mgr.chat_id == chat_id):
                self._status_mgr = None
                self._status_category = ""
            return True
        entry = self._status_clear_retries.get((chat_id, message_id))
        if entry is not None and entry["next_at"] > self.clock():
            return False  # backing off; retry processor owns it
        landed = self._attempt_clear_edit(
            chat_id, message_id, pane_label, reason)
        if self._status_mgr is not None and \
                self._status_mgr.chat_id == chat_id:
            # Discard either way: on failure the retry queue owns
            # the clear, and the manager's coalesced pending card
            # must never tick-resurrect over it.
            self._status_mgr = None
            self._status_category = ""
        if landed:
            self._status_clear_retries.pop((chat_id, message_id), None)
            self._remove_pending_clear_persisted(chat_id, message_id)
            return True
        self._add_pending_clear_persisted(chat_id, message_id)
        self._schedule_clear_retry(
            chat_id, message_id, pane_label, reason,
            delay=STATUS_RETRY_INITIAL_SECONDS)
        return False

    def _process_status_retries(self) -> None:
        """Retry failed status clear/refresh edits with backoff.
        Seeds clear retries from persisted ids (local unpair while
        the daemon was down, restart, re-pair to a new owner).
        Never raises."""
        now = self.clock()
        try:
            state = self.store.load()
        except Exception:
            return
        for chat_id, message_id in state.pending_status_clears:
            if (chat_id, message_id) not in self._status_clear_retries:
                self._schedule_clear_retry(
                    chat_id, message_id, None,
                    "\u26aa Status cleared", delay=0.0)
        for (chat_id, message_id), entry in list(
                self._status_clear_retries.items()):
            if now < entry["next_at"]:
                continue
            if state.paired and chat_id == state.chat_id and \
                    message_id == state.status_message_id and \
                    state.status_chat_id in (None, chat_id):
                # Same chat re-paired and this is again the current
                # card: overwriting it with current status is the
                # clear; a terminal edit would kill the live card.
                if self._show_status(state, force=True):
                    self._status_clear_retries.pop(
                        (chat_id, message_id), None)
                    self._remove_pending_clear_persisted(
                        chat_id, message_id)
                else:
                    entry["next_at"] = now + entry["backoff"]
                    entry["backoff"] = min(
                        entry["backoff"] * 2, STATUS_RETRY_MAX_SECONDS)
                continue
            if self._attempt_clear_edit(
                    chat_id, message_id, entry["pane"],
                    entry["reason"]):
                if self._status_mgr is not None and \
                        self._status_mgr.chat_id == chat_id and \
                        self._status_mgr.message_id == message_id:
                    self._status_mgr = None
                    self._status_category = ""
                self._status_clear_retries.pop(
                    (chat_id, message_id), None)
                self._remove_pending_clear_persisted(
                    chat_id, message_id)
            else:
                entry["next_at"] = now + entry["backoff"]
                entry["backoff"] = min(
                    entry["backoff"] * 2, STATUS_RETRY_MAX_SECONDS)
                self._add_pending_clear_persisted(chat_id, message_id)
        if self._status_refresh_retry_at and \
                now >= self._status_refresh_retry_at:
            self._status_refresh_retry_at = 0.0
            try:
                state = self.store.load()
            except Exception:
                return
            if state.paired:
                # Renders fresh state; failure reschedules itself.
                self._show_status(state, force=True)

    def _show_status(self, state: State, *, force: bool = False,
                     create_if_missing: bool = False,
                     capture_foreground: bool = False) -> bool:
        """Create/pin or edit the pinned status card; persist its id.
        Best-effort: a Telegram UI failure must not break commands,
        but it is retried with backoff (see _process_status_retries)
        so an expiry/pause edit cannot strand pane text pinned.
        Creation only on pair//status so a fresh status message never
        buries a just-sent approval/result card. The activity line
        is pane text: it is audited fail-closed before the edit,
        and suppressed (headline still shows) if audit fails.
        Returns True when the card was shown/coalesced/unchanged."""
        if not state.paired:
            return False
        if not create_if_missing and self._status_mgr is None \
                and state.status_message_id is None:
            return False
        if capture_foreground and state.pane:
            # Derived label only; throttled inside. Audit best-effort:
            # status must answer even if the audit disk is full.
            self.audit.record_best_effort(
                "status_foreground", outcome="checked",
                generation=state.generation, pane=state.pane)
            self._capture_foreground(state.pane)
        activity = self._current_activity(state)[0]
        include_activity = self._audit_activity_disclosure(
            state, activity)
        category, card = self._status_card(
            state, include_activity=include_activity)
        try:
            if self._status_mgr is not None and \
                    self._status_mgr.chat_id != state.chat_id:
                # Owner/chat changed under us: clear the old card
                # instead of editing it or tick-resurrecting its
                # coalesced pending card into the old chat.
                old_mgr, self._status_mgr = self._status_mgr, None
                if old_mgr.message_id is not None:
                    self._clear_status_card(
                        old_mgr.chat_id, old_mgr.message_id, None,
                        "\u26aa Status cleared \u2014 pairing changed")
            if state.status_message_id is not None and \
                    state.status_chat_id not in (None, state.chat_id):
                # Persisted card belongs to a previous chat: never
                # adopt its id into this chat; clear it instead.
                self._clear_status_card(
                    state.status_chat_id, state.status_message_id,
                    None,
                    "\u26aa Status cleared \u2014 pairing changed")
                state = self.store.load()
                if not state.paired:
                    return False
            if self._status_mgr is None:
                transport = _StatusTransport(self.telegram)
                self._status_mgr = ui.StatusCardManager(
                    transport, state.chat_id, clock=self.clock)
                if state.status_message_id is not None and \
                        state.status_chat_id in (None, state.chat_id):
                    self._status_mgr.message_id = \
                        state.status_message_id
            try:
                self._status_mgr.show(card, force=force)
            except Exception as exc:
                if not ui.is_missing_message_error(exc):
                    raise
                # Pinned card was deleted (pin/edit not-found;
                # manager normally recreates itself, this is the
                # belt-and-braces path): recreate + re-pin once.
                self._status_mgr.message_id = None
                self._status_mgr._pinned = False
                self._status_mgr._last_card = None
                self._status_mgr.show(card, force=True)
            # Stamp only after the edit landed (or coalesced into
            # the manager, which retries on tick): a failed edit
            # must not suppress the category-change retry.
            self._status_category = category
            self._status_refreshed_at = self.clock()
            self._status_refresh_retry_at = 0.0
            self._status_refresh_backoff = STATUS_RETRY_INITIAL_SECONDS
            message_id = self._status_mgr.message_id
            chat_id = state.chat_id

            def mutate(fresh: State) -> None:
                pair = (chat_id, message_id)
                if fresh.paired and fresh.chat_id == chat_id:
                    fresh.status_message_id = message_id
                    fresh.status_chat_id = chat_id
                    if pair in fresh.pending_status_clears:
                        fresh.pending_status_clears.remove(pair)
                elif pair not in fresh.pending_status_clears:
                    # Owner changed mid-render: this card is now a
                    # previous owner's card awaiting clear, never
                    # the current status card.
                    fresh.pending_status_clears.append(pair)
                    del fresh.pending_status_clears[:-500]
            if not self._persist_status_bookkeeping(mutate):
                raise MuseTGError("status card id not persisted")
            self._status_clear_retries.pop((chat_id, message_id), None)
            return True
        except Exception:
            # Retry with backoff instead of stranding the old card
            # (activity line included) until some unrelated event.
            delay = self._status_refresh_backoff
            self._status_refresh_retry_at = self.clock() + delay
            self._status_refresh_backoff = min(
                delay * 2, STATUS_RETRY_MAX_SECONDS)
            return False

    @staticmethod
    def _state_snapshot(state: State) -> tuple:
        return (state.paired, state.paused, state.generation,
                state.pane, state.chat_id, state.owner_id,
                state.status_chat_id, state.status_message_id,
                tuple(state.pending_status_clears))

    def _reconcile_local_state(self) -> None:
        """Notice local CLI state changes on the poll cycle.

        Local pause/unpair/set-pane bump the generation in another
        process; without this the pinned card (and any activity
        line on it) goes stale until the next Telegram update.
        Owner/chat and pane transitions also drop pane evidence
        observed under the old binding. Never raises."""
        try:
            state = self.store.load()
        except Exception:
            return
        snapshot = self._state_snapshot(state)
        previous = self._last_seen_state
        self._last_seen_state = snapshot
        # Status ids/pending clears alone changing is our own card
        # bookkeeping, not a local control change.
        if previous is None or previous[:6] == snapshot[:6]:
            return
        was_paired, was_paused, _gen, was_pane, was_chat, was_owner, \
            was_status_chat, was_status_id, _clears = previous
        if was_paired and not state.paired:
            # Local unpair: revoke in-memory bindings, drop pane
            # evidence, and clear the pinned card in the old chat.
            # (CLI unpair also persisted the ids as a pending
            # clear, so a failed edit here still retries.)
            if self._status_mgr is not None and \
                    self._status_mgr.chat_id == was_chat and \
                    self._status_mgr.message_id is not None:
                message_id = self._status_mgr.message_id
            elif was_status_chat in (None, was_chat):
                message_id = was_status_id
            else:
                message_id = None
            self.pending = None
            self._waiting_answer = None
            self._result_cards.clear()
            self._cancel_auto_reply()
            self._clear_pane_evidence()
            self._clear_status_card(
                was_chat, message_id, was_pane,
                "\u26aa Unpaired \u2014 status cleared")
            return
        if not state.paired:
            if was_pane != state.pane:
                self._clear_pane_evidence()
            return
        owner_changed = was_paired and (
            was_owner != state.owner_id or was_chat != state.chat_id)
        if owner_changed or not was_paired:
            # Unpair+re-pair (possibly to a different owner) inside
            # one poll cycle lands here, not in the unpair branch:
            # the old owner's card/evidence must not carry over.
            self.pending = None
            self._waiting_answer = None
            self._result_cards.clear()
            self._cancel_auto_reply()
            self._clear_pane_evidence()
            if was_paired:
                if self._status_mgr is not None and \
                        self._status_mgr.chat_id == was_chat and \
                        self._status_mgr.message_id is not None:
                    message_id = self._status_mgr.message_id
                elif was_status_chat in (None, was_chat):
                    message_id = was_status_id
                else:
                    message_id = None
                self._clear_status_card(
                    was_chat, message_id, was_pane,
                    "\u26aa Status cleared \u2014 pairing changed")
            self._show_status(state, force=True)
            return
        if was_pane != state.pane:
            # Local set-pane: evidence was observed on the old
            # pane and must not headline the new, unchecked one.
            self.pending = None
            self._waiting_answer = None
            self._cancel_auto_reply()
            self._clear_pane_evidence()
        elif not was_paused and state.paused:
            # Local pause: mirror Telegram pause.
            self.pending = None
            self._waiting_answer = None
            self._cancel_auto_reply()
        self._show_status(state, force=True)

    def _refresh_status_if_state_changed(self, state: State) -> None:
        """Immediate pinned-card refresh on a headline-category
        change (working->quiet, done, waiting). The card manager
        still throttles/coalesces edits and skips unchanged text.
        A failed edit backs off instead of retrying every poll."""
        if self._status_refresh_retry_at > self.clock():
            return
        category, _lines = self._status_lines(state)
        if category != self._status_category:
            self._show_status(state)

    def _maybe_refresh_status(self) -> None:
        """Poll-cycle status upkeep, never raises:
        - reconcile local CLI pause/unpair/set-pane/owner changes;
        - retry failed status clear/refresh edits with backoff;
        - expire finished-watch activity off the pinned card;
        - age tick while a watch runs: at most one edit per
          STATUS_REFRESH_SECONDS, manager suppresses unchanged."""
        self._reconcile_local_state()
        self._process_status_retries()
        now = self.clock()
        if self._status_refresh_retry_at > now:
            return  # backing off; retry processor owns the next try
        activity_expired = bool(
            self._last_activity and self._last_activity_expires_at
            and now > self._last_activity_expires_at
            and self._auto_reply is None)
        if activity_expired:
            self._clear_activity()
            try:
                state = self.store.load()
            except Exception:
                return
            if state.paired:
                # Failure schedules a backoff retry in _show_status;
                # the activity is already out of memory, so the
                # retry renders without it.
                self._show_status(state, force=True)
            return
        if self._auto_reply is None:
            return
        if now - self._status_refreshed_at < STATUS_REFRESH_SECONDS:
            return
        try:
            state = self.store.load()
        except Exception:
            return
        if state.paired:
            self._show_status(state)

    # -- watch persistence + startup reconciliation ----------------------

    @property
    def _watch_path(self) -> Path:
        return self.store.home / "watch.json"

    def _persist_watch(self) -> bool:
        """Watch record with no pane/message text or transcript so a
        restart can resume or honestly report the watch. Best-effort:
        a failed persist degrades to the old in-memory behaviour,
        never blocks a send that already happened."""
        watch = self._auto_reply or self._auto_reply_resume
        if watch is None:
            return self._clear_persisted_watch()
        record = {
            "version": 1, "pane": watch.pane, "chat_id": watch.chat_id,
            "owner_id": watch.owner_id, "generation": watch.generation,
            "baseline_hash": watch.baseline_hash,
            "started": watch.started, "deadline": watch.deadline,
            "last_hash": watch.last_hash, "stable": watch.stable,
            "changed": watch.changed,
            "resume": self._auto_reply is None,
        }
        try:
            self.store.home.mkdir(parents=True, exist_ok=True)
            tmp = self._watch_path.with_name(
                f"watch.json.{os.getpid()}.{secrets.token_hex(4)}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
            try:
                os.write(fd, (json.dumps(record, sort_keys=True)
                              + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self._watch_path)
            self._watch_persist_failed = False
            return True
        except OSError as exc:
            self._watch_persist_failed = True
            print(f"muse-tg: watch persist failed ({exc}); restart "
                  "may lose the watch", file=sys.stderr)
            return False

    def _clear_persisted_watch(self) -> bool:
        for _attempt in range(2):
            try:
                self._watch_path.unlink()
                self._watch_persist_failed = False
                return True
            except FileNotFoundError:
                self._watch_persist_failed = False
                return True
            except OSError:
                continue
        # A stale watch file could resurrect a finished watch after
        # restart and duplicate its card: surface, never silent.
        self._watch_persist_failed = True
        print("muse-tg: watch clear failed; stale watch.json may "
              "resurrect after restart", file=sys.stderr)
        return False

    def _load_persisted_watch(self) -> tuple[Optional[AutoReplyWatch],
                                             bool, bool]:
        """(watch, resume_flag, corrupt). Strict shape validation:
        a corrupt/foreign record is dropped, never guessed at."""
        if not self._watch_path.exists():
            return None, False, False
        try:
            raw = json.loads(self._watch_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("version") != 1:
                raise ValueError("shape")
            def req_int(key: str) -> int:
                value = raw[key]
                if not isinstance(value, int) or isinstance(value, bool):
                    raise ValueError(key)
                return value
            def req_float(key: str) -> float:
                value = raw[key]
                if not isinstance(value, (int, float)) \
                        or isinstance(value, bool) \
                        or value != value \
                        or value in (float("inf"), float("-inf")):
                    raise ValueError(key)
                return float(value)
            pane, baseline = raw["pane"], raw["baseline_hash"]
            if not isinstance(pane, str) or not pane \
                    or not isinstance(baseline, str) \
                    or not re.fullmatch(r"[0-9a-f]{64}", baseline):
                raise ValueError("pane/baseline")
            last_hash = raw.get("last_hash", "")
            if not isinstance(last_hash, str) or (
                    last_hash and not re.fullmatch(r"[0-9a-f]{64}",
                                                   last_hash)):
                raise ValueError("last_hash")
            if not isinstance(raw.get("changed"), bool) \
                    or not isinstance(raw.get("resume"), bool):
                raise ValueError("flags")
            watch = AutoReplyWatch(
                pane=pane, chat_id=req_int("chat_id"),
                owner_id=req_int("owner_id"),
                generation=req_int("generation"),
                baseline_hash=baseline, started=req_float("started"),
                deadline=req_float("deadline"),
                next_poll=self.clock(),  # check immediately on resume
                last_hash=last_hash, stable=req_int("stable"),
                changed=raw["changed"],
                # Transcript is pane text, never persisted: a resumed
                # result is honestly labelled truncated.
                transcript_truncated=True,
                # First post-restart screen may differ because
                # output changed while the relay was down.
                first_observation_pending=True,
                resume_reason="restart")
            if watch.stable < 0 or watch.generation < 0:
                raise ValueError("negative")
            return watch, raw["resume"], False
        except Exception:
            return None, False, True

    def _send_resume_card(self, state: State,
                          watch: AutoReplyWatch) -> None:
        """Fresh Keep-waiting card after restart: the pre-restart
        result card's button is dead (cards are memory-only), so a
        restored timeout watch needs a new tappable card or it can
        never resume. No pane text on this card."""
        duration = max(0.0, self.clock() - watch.started)
        card = ui.ResultCard(
            pane_label=watch.pane, agent_label=self._agent_label,
            outcome="timeout",
            duration_label=f"{int(duration)}s",
            duration_seconds=duration, summary_source="",
            captured_label=self._hhmm(self.clock()),
            truncation_note="Watch restored after relay restart; "
                            "earlier captured output was not kept.")
        try:
            message_id = self._send_card(watch.chat_id, card.render())
        except Exception:
            # Card failed: auto-resume watching instead of stranding
            # the watch with no way to resume it.
            watch.started = self.clock()
            watch.deadline = self.clock() + AUTO_REPLY_TIMEOUT_SECONDS
            watch.next_poll = self.clock() + AUTO_REPLY_POLL_SECONDS
            self._auto_reply, self._auto_reply_resume = watch, None
            self._persist_watch()
            return
        self._result_cards[card.nonce] = (
            card, message_id, self.clock() + 3600,
            state.generation, watch.pane)

    def _take_dropped_counts(self) -> tuple:
        """Consume the startup dropped-owner counts exactly once, so
        a second reconcile can never re-ping the same loss."""
        taken = (self._dropped_messages, self._dropped_taps,
                 self._dropped_floor, self._dropped_peek_known,
                 self._dropped_owner_id, self._dropped_chat_id)
        self._dropped_messages = 0
        self._dropped_taps = 0
        self._dropped_floor = False
        self._dropped_peek_known = False
        self._dropped_owner_id = None
        self._dropped_chat_id = None
        return taken

    @staticmethod
    def _dropped_sentence(messages: int, taps: int, floor: bool) -> str:
        parts = []
        if messages:
            parts.append(f"{messages} message"
                         + ("" if messages == 1 else "s"))
        if taps:
            parts.append(f"{taps} tap" + ("" if taps == 1 else "s"))
        return ("It dropped " + ("at least " if floor else "")
                + " and ".join(parts)
                + " you sent while it was down - resend if needed.")

    def startup_reconcile(self) -> None:
        """After drop-pending at startup: resume the persisted watch
        silently (result/Keep-waiting card follows) and ping only on
        real loss: a lost/corrupt watch, or owner messages/taps that
        were queued while down and dropped unexecuted. Plain restarts
        (empty queue, strangers only) never send a Telegram message.
        Best-effort, never raises."""
        dropped = self._take_dropped_counts()
        try:
            state = self.store.load()
        except Exception:
            return
        watch, resume, corrupt = self._load_persisted_watch()
        if not state.paired:
            if watch is not None or corrupt:
                self._clear_persisted_watch()  # unpaired while down
            # Local unpair while the daemon was down preserved the
            # pinned card's ids as a pending clear: land it now
            # (retried with backoff if Telegram refuses), instead
            # of stranding the activity line pinned indefinitely.
            if state.status_message_id is not None and \
                    state.status_chat_id is not None:
                self._clear_status_card(
                    state.status_chat_id, state.status_message_id,
                    state.pane,
                    "\u26aa Unpaired \u2014 status cleared")
            for chat_id, message_id in list(
                    state.pending_status_clears):
                self._clear_status_card(
                    chat_id, message_id, state.pane,
                    "\u26aa Unpaired \u2014 status cleared")
            self._process_status_retries()
            return
        # Paired (possibly re-paired to a new owner while down):
        # clear any previous owner's pinned card before showing
        # this owner's status. Same-chat pending clears are
        # overwritten by the status refresh below.
        self._process_status_retries()
        notice: Optional[str] = None
        must_report = False  # real loss only: plain/resumed silent
        resume_card_watch: Optional[AutoReplyWatch] = None
        (d_messages, d_taps, d_floor, d_known,
         d_owner, d_chat) = dropped
        # Only ping the same owner/chat the dropped updates belonged
        # to; an unpair/re-pair between peek and reconcile silences it.
        dropped_total = (d_messages + d_taps
                         if d_owner == state.owner_id
                         and d_chat == state.chat_id else 0)
        if watch is not None and not corrupt:
            valid = (not state.paused
                     and state.owner_id == watch.owner_id
                     and state.chat_id == watch.chat_id
                     and state.pane == watch.pane
                     and state.generation == watch.generation)
            if valid and resume:
                self._auto_reply_resume = watch
                resume_card_watch = watch
                # Silent: fresh Keep-waiting card is the signal.
            elif valid:
                self._auto_reply = watch
                # Silent: result card will follow; pinned status
                # refresh below shows the resumed watch.
            else:
                self._clear_persisted_watch()
                must_report = True
                notice = ("Relay restarted — previous watch was lost "
                          "(state changed while it was down); "
                          "/capture to see the pane.")
            self.audit.record_best_effort(
                "auto_reply",
                outcome="resumed" if valid else "lost_on_restart",
                generation=state.generation, pane=state.pane)
        elif corrupt:
            self._clear_persisted_watch()
            must_report = True
            notice = ("Relay restarted — previous watch record was "
                      "corrupt and dropped; /capture to see the pane.")
        # else: plain restart, no watch — silent unless owner
        # updates were dropped, which is real loss and pings once.
        if dropped_total:
            sentence = self._dropped_sentence(d_messages, d_taps, d_floor)
            notice = (f"{notice} {sentence}" if notice else
                      "Relay restarted. " + sentence)
            must_report = True
            self.audit.record_best_effort(
                "startup_dropped_updates",
                outcome="owner_updates_dropped",
                generation=state.generation, pane=state.pane,
                count=dropped_total)
        elif must_report and notice is not None and not d_known:
            # Peek failed/never ran: queue contents unknown, so keep
            # the generic resend hint on an already-pinging notice.
            # A successful peek proving zero owner drops omits it.
            notice += (" Messages sent while it was down were "
                       "dropped — resend if needed.")
        if must_report and notice is not None:
            try:
                self._reply(state.chat_id, notice)
            except Exception:
                pass  # still refresh status / resume card below
        if resume_card_watch is not None:
            self._send_resume_card(state, resume_card_watch)
        # Refresh pinned card: a pre-restart card may carry an
        # activity line this process no longer holds. Edit-in-place,
        # no ping.
        self._show_status(state, force=True)

    def _peek_pending_owner_counts(self) -> Optional[tuple]:
        """Count the paired owner's queued updates WITHOUT acking or
        executing any of them, just before drop-pending discards the
        queue. getUpdates offset=0 confirms nothing (Telegram acks an
        update only when a later offset exceeds its update_id), and
        nothing here is handled, so stale approvals still never run.

        Returns (messages, taps, floor, owner_id, chat_id), where
        floor means the Bot API 100-update cap was hit and the count
        is a lower bound. Returns None on any failure (unpaired
        returns zero counts without calling Telegram): the caller
        falls back to the plain silent drop, never pinging on
        uncertainty and never blocking startup. Strangers' queued
        updates are not counted."""
        try:
            state = self.store.load()
        except Exception:
            return None
        if not state.paired:
            return (0, 0, False, None, None)
        try:
            updates = self.telegram.get_updates(0, 0)
        except Exception as exc:  # unreachable, 401/409, fake gaps...
            print("muse-tg: pending-queue peek failed "
                  f"({type(exc).__name__}); dropping silently",
                  file=sys.stderr)
            return None
        if not isinstance(updates, list):
            return None
        messages = taps = 0
        seen_ids = set()
        for update in updates:
            if not isinstance(update, dict):
                continue
            update_id = update.get("update_id")
            if isinstance(update_id, int) \
                    and not isinstance(update_id, bool):
                if update_id in seen_ids:
                    continue
                seen_ids.add(update_id)
            message = update.get("message")
            callback = update.get("callback_query")
            if isinstance(message, dict):
                if self._sender(message) == (state.owner_id,
                                              state.chat_id):
                    messages += 1
            elif isinstance(callback, dict):
                sender = callback.get("from")
                cb_message = callback.get("message")
                # Mirror _handle_callback's identity check exactly:
                # owner in the paired private chat, non-bot,
                # non-forwarded. Anything else would have been
                # refused anyway, so it is not a loss worth a ping.
                if isinstance(sender, dict) \
                        and isinstance(cb_message, dict) \
                        and self._sender({**cb_message,
                                          "from": sender}) == \
                        (state.owner_id, state.chat_id):
                    taps += 1
        return (messages, taps, len(updates) >= 100,
                state.owner_id, state.chat_id)

    def _drop_pending_with_retry(self) -> None:
        """Drop queued updates at startup, retrying transient
        Telegram failures with backoff instead of exiting into a
        supervisor crash loop. 401/409 stay fatal.

        Each attempt peeks at the queue immediately before dropping
        it (minimising the window where a just-arrived owner message
        could be dropped uncounted; that residual window cannot be
        closed without executing queued updates, which stays banned).
        The best count seen is kept for startup_reconcile: a peek
        that fails after an earlier successful one makes the count a
        lower bound, as does hitting the 100-update peek cap."""
        backoff = 1.0
        best: Optional[tuple] = None
        floor = False
        while True:
            peek = self._peek_pending_owner_counts()
            if peek is not None:
                if best is None or peek[3:] != best[3:]:
                    # First peek, or pairing changed between attempts:
                    # only the current owner's drops may ping them.
                    best = peek
                    floor = peek[2]
                else:
                    # Component-wise max across attempts: anything
                    # seen queued during startup and not executed is
                    # a loss, even if a later peek no longer shows it
                    # (acked elsewhere / expired). Any disagreement
                    # between peeks makes the count a lower bound.
                    merged = (max(best[0], peek[0]),
                              max(best[1], peek[1]),
                              best[2] or peek[2], peek[3], peek[4])
                    if merged[:2] != peek[:2]:
                        floor = True
                    best = merged
                    floor = floor or peek[2]
            elif best is not None:
                floor = True  # later arrivals may be uncounted
            try:
                self.telegram.delete_webhook_drop_pending()
                if best is not None:
                    (self._dropped_messages, self._dropped_taps,
                     _cap, self._dropped_owner_id,
                     self._dropped_chat_id) = best
                    self._dropped_floor = floor
                    self._dropped_peek_known = True
                return
            except TelegramError as exc:
                if exc.code in (401, 409):
                    raise MuseTGError(
                        f"{exc} -- fatal: "
                        + ("token revoked/invalid; re-run "
                           "`muse-tg login`."
                           if exc.code == 401 else
                           "another poller owns this bot.")) from None
                delay = exc.retry_after or backoff
                print(f"muse-tg: {exc}; retrying in {delay:.0f}s",
                      file=sys.stderr)
            except MuseTGError as exc:
                delay = backoff
                print(f"muse-tg: {exc}; retrying in {delay:.0f}s",
                      file=sys.stderr)
            self.sleeper(delay)
            backoff = min(backoff * 2, 60.0)

    def _audit_refused(self, state: State, user_id: Optional[int]) -> None:
        now = self.clock()
        if now - self._last_refused_audit < REFUSED_AUDIT_MIN_INTERVAL:
            return
        self._last_refused_audit = now
        try:
            self.audit.record("update_refused", outcome="not_owner",
                              generation=state.generation, user_id=user_id)
        except MuseTGError:
            pass  # refusing is already the safe outcome

    def _fresh_message(self, message: dict) -> bool:
        date = message.get("date")
        if not isinstance(date, (int, float)) or isinstance(date, bool):
            return False
        age = self.clock() - float(date)
        return -MESSAGE_MAX_FUTURE_SECONDS <= age <= MESSAGE_MAX_AGE_SECONDS

    @staticmethod
    def _sender(message: dict) -> Optional[tuple[int, int]]:
        """(user_id, chat_id) for a private, non-bot, non-forwarded msg."""
        chat = message.get("chat")
        sender = message.get("from")
        if not isinstance(chat, dict) or not isinstance(sender, dict):
            return None
        if chat.get("type") != "private" or sender.get("is_bot"):
            return None
        if "forward_origin" in message or "forward_from" in message:
            return None
        user_id, chat_id = sender.get("id"), chat.get("id")
        if not isinstance(user_id, int) or isinstance(user_id, bool) \
                or not isinstance(chat_id, int) or isinstance(chat_id, bool):
            return None
        return user_id, chat_id

    # -- main entry ------------------------------------------------------

    def handle_update(self, update: dict) -> bool:
        """Handle one update. Returns False when the daemon must stop."""
        state = self.store.load()  # fresh: local unpair/pause applies live
        update_id = update.get("update_id")
        if not isinstance(update_id, int) or isinstance(update_id, bool):
            return True
        if update_id < self.offset:
            return True  # replay / already handled this run
        self.offset = update_id + 1
        if isinstance(update.get("message"), dict):
            return self._handle_message(state, update["message"])
        if isinstance(update.get("callback_query"), dict):
            return self._handle_callback(state, update["callback_query"])
        return True  # edited_message / channel_post / etc: ignored

    # -- pairing ---------------------------------------------------------

    def _handle_pairing(self, state: State, message: dict,
                        user_id: int, chat_id: int, text: str) -> bool:
        parts = text.split()
        if len(parts) != 2 or parts[0].split("@")[0] != "/start":
            return True  # silence for everything else pre-pairing
        now = self.clock()
        if (not state.pairing_hash or now > state.pairing_expires
                or state.pairing_attempts >= PAIRING_MAX_ATTEMPTS):
            return True  # no live pairing window: silence
        if not hmac.compare_digest(_sha256(parts[1]), state.pairing_hash):
            state.pairing_attempts += 1
            if state.pairing_attempts >= PAIRING_MAX_ATTEMPTS:
                state.pairing_hash = None
            self.store.save(state)
            self.audit.record_best_effort(
                "pair", outcome="bad_code",
                generation=state.generation, user_id=user_id)
            return True  # silence: do not confirm a live pairing window
        # A previous owner's pinned card/evidence must not carry
        # over: remember its ids for clearing, drop pane evidence,
        # and never adopt the old card id into the new chat.
        old_status = None
        if state.status_message_id is not None and \
                state.status_chat_id not in (None, chat_id):
            old_status = (state.status_chat_id,
                          state.status_message_id)
            state.status_message_id = None
            state.status_chat_id = None
        self.pending = None
        self._waiting_answer = None
        self._result_cards.clear()
        self._cancel_auto_reply()
        self._clear_pane_evidence()
        if self._status_mgr is not None and \
                self._status_mgr.chat_id != chat_id:
            self._status_mgr = None
            self._status_category = ""
        state.owner_id, state.chat_id = user_id, chat_id
        state.pairing_hash = None
        state.pairing_attempts = 0
        state.paused = False
        state.bump()
        self.audit.record("pair", outcome="paired",
                          generation=state.generation, user_id=user_id)
        self.store.save(state)
        if old_status is not None:
            # After the pairing save, so the pending-clear
            # bookkeeping cannot be overwritten by it.
            self._clear_status_card(
                old_status[0], old_status[1], None,
                "\u26aa Status cleared \u2014 pairing changed")
        self._process_status_retries()
        pane_note = (f"Pane: {state.pane}" if state.pane else
                     "No pane set yet: run `muse-tg set-pane <session>` "
                     "on the PC.")
        self._reply(chat_id, f"Paired as user {user_id} in chat {chat_id}. "
                             f"{pane_note}\n{HELP_TEXT}")
        self._show_status(state, force=True, create_if_missing=True)
        return True

    # -- messages --------------------------------------------------------

    def _handle_message(self, state: State, message: dict) -> bool:
        ids = self._sender(message)
        text = message.get("text")
        if ids is None or not isinstance(text, str):
            return True
        if not self._fresh_message(message):
            return True  # queued while offline: never execute late
        user_id, chat_id = ids
        if not state.paired:
            return self._handle_pairing(state, message, user_id, chat_id, text)
        if user_id != state.owner_id or chat_id != state.chat_id:
            self._audit_refused(state, user_id)
            return True  # silence: do not confirm the bot is alive

        command = text.strip().split("@")[0].split()[0] if text.strip() else ""
        if command == "/send":
            # Escape hatch so agent slash-commands (/compact, /model)
            # can be typed: everything after "/send " is approval text.
            payload = text.strip()[len("/send"):].lstrip()
            return self._handle_plain_text(state, chat_id, payload)
        if command.startswith("/"):
            return self._handle_command(state, chat_id, text.strip(), command)
        return self._handle_plain_text(state, chat_id, text)

    def _handle_command(self, state: State, chat_id: int,
                        text: str, command: str) -> bool:
        if command in ("/help", "/start"):
            self._reply(chat_id, HELP_TEXT)
        elif command == "/status":
            if state.pane:
                self.audit.record_best_effort(
                    "status_foreground", outcome="checked",
                    generation=state.generation, pane=state.pane)
                self._capture_foreground(state.pane)
            # Activity line is pane text: audit fail-closed before
            # disclosing it in the reply (headline still answers).
            include_activity = self._audit_activity_disclosure(
                state, self._current_activity(state)[0])
            detail = "\n".join(self._status_detail_lines(
                state, include_activity=include_activity))
            self._reply(chat_id,
                        f"{detail}\n"
                        f"Details:\n"
                        f"paired: yes\npane: {state.pane or '(not set)'}\n"
                        f"paused: {state.paused}\n"
                        f"generation: {state.generation}")
            self._show_status(state, force=True, create_if_missing=True)
        elif command == "/capture":
            self._do_capture(state, chat_id)
        elif command == "/pause":
            self.pending = None
            self._cancel_auto_reply()
            self._waiting_answer = None
            state.paused = True
            state.bump()
            self.store.save(state)  # persist first: audit must not block it
            self.audit.record_best_effort(
                "pause", outcome="paused",
                generation=state.generation, pane=state.pane)
            self._resolve_approval_card(chat_id, "superseded", "(paused)")
            self._reply(chat_id, "Paused. Typing blocked; pending approval discarded.")
            self._show_status(state, force=True)
        elif command == "/resume":
            state.paused = False
            state.bump()
            self.audit.record("resume", outcome="resumed",
                              generation=state.generation, pane=state.pane)
            self.store.save(state)
            self._reply(chat_id, "Resumed. Text you send still needs Approve.")
            self._show_status(state, force=True)
        elif command == "/kill":
            self.pending = None
            self._cancel_auto_reply()
            self._waiting_answer = None
            state.paused = True
            state.bump()
            self.store.save(state)
            self.audit.record_best_effort(
                "kill", outcome="daemon_stopping",
                generation=state.generation, pane=state.pane)
            # Refresh pinned card (paused, activity cleared by the
            # cancel above) before stopping, so no pane text or
            # live-looking headline stays pinned.
            self._show_status(state, force=True)
            self._reply(chat_id, "Killed. Daemon stopping and staying paused; "
                                 "restart it locally on the PC to continue.")
            return False
        elif command == "/unpair":
            if text.split() != ["/unpair", "yes"]:
                self._reply(chat_id, "Send `/unpair yes` to revoke this account.")
                return True
            self.pending = None
            self._cancel_auto_reply()
            self._waiting_answer = None
            self._clear_pane_evidence()
            self._resolve_approval_card(chat_id, "superseded", "(unpaired)")
            # Clear the pinned card before dropping its id: no
            # activity line or live-looking buttons stay pinned
            # in the now-unpaired chat. A failed clear persists
            # the ids as a pending clear and retries with
            # backoff; reload so that bookkeeping is not
            # overwritten by the unpair save below. Prefer the
            # manager's id like the reconcile paths: manager and
            # persisted state can diverge (manager holds the
            # activity card, state id None), and clearing only
            # the persisted id would strand that card. If both
            # ids exist and differ, clear both. Each id must be
            # cleared in the chat its card actually lives in:
            # the persisted card may belong to a previous chat
            # (unpair as first command after restart/re-pair,
            # before _show_status reconciles it), and clearing
            # it in the current chat would edit a wrong/nonexistent
            # message, read as landed, and strand the real card.
            clear_pairs = []
            if self._status_mgr is not None and \
                    self._status_mgr.message_id is not None:
                clear_pairs.append((self._status_mgr.chat_id,
                                    self._status_mgr.message_id))
            if state.status_message_id is not None:
                pair = (state.status_chat_id or chat_id,
                        state.status_message_id)
                if pair not in clear_pairs:
                    clear_pairs.append(pair)
            if not clear_pairs:
                self._clear_status_card(
                    chat_id, None, state.pane,
                    "\u26aa Unpaired \u2014 status cleared")
            for card_chat, message_id in clear_pairs:
                self._clear_status_card(
                    card_chat, message_id, state.pane,
                    "\u26aa Unpaired \u2014 status cleared")
            self._result_cards.clear()
            try:
                state = self.store.load()
            except Exception:
                pass
            state.owner_id = state.chat_id = None
            state.status_message_id = None
            state.status_chat_id = None
            state.pairing_hash = None
            state.pairing_expires = 0.0
            state.pairing_attempts = 0
            state.paused = True
            state.bump()
            self.store.save(state)
            self.audit.record_best_effort(
                "unpair", outcome="unpaired_via_telegram",
                generation=state.generation)
            self._reply(chat_id, "Unpaired. This account can no longer "
                                 "control the pane. Re-pair locally with "
                                 "`muse-tg pair`.")
        else:
            self._reply(chat_id, "Unknown command.\n" + HELP_TEXT)
        return True

    @staticmethod
    def _screen_truncation_note(cleaned: str) -> str:
        return ("Last screen only — earlier output may have "
                "scrolled off (capture is screen, not scrollback).")

    def _do_capture(self, state: State, chat_id: int) -> None:
        if not state.pane:
            self._reply(chat_id, "No pane set. Run `muse-tg set-pane <session>` on the PC.")
            return
        now = self.clock()
        if now - self._last_capture < CAPTURE_COOLDOWN_SECONDS:
            self._reply(chat_id, "Capture cooldown; try again in a few seconds.")
            return
        self._last_capture = now
        # Audit before disclosure, fail-closed.
        self.audit.record("capture", outcome="requested",
                          generation=state.generation, pane=state.pane)
        try:
            screen = self.bridge.capture(state.pane)
        except Exception as exc:  # bridge errors carry no pane text
            self._reply(chat_id, f"Capture failed ({type(exc).__name__}). "
                                 "Check `muse-tg doctor` on the PC.")
            return
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        self._record_pane_evidence(state.pane, cleaned)
        raw = ui.tail_lines(
            ui.clean_pane_text(sanitize_pane(screen)),
            ui.RAW_TAIL_MAX)
        card = ui.ResultCard(
            pane_label=state.pane, agent_label=self._agent_label,
            outcome="capture", duration_label="", duration_seconds=0.0,
            summary_source=cleaned,
            captured_label=datetime.fromtimestamp(
                self.clock(), timezone.utc).strftime("%H:%M UTC"),
            raw_tail_text=raw,
            raw_lines=len([l for l in raw.split("\n") if l.strip()]),
            truncation_note=self._screen_truncation_note(cleaned))
        try:
            message_id = self._send_card(chat_id, card.render())
        except Exception:
            self.pending = None
            self._reply(chat_id, "Approval card failed to send; "
                                 "nothing typed. Send the text again.")
            return True
        if message_id is None and not hasattr(self.telegram, "send_card"):
            note = (f"\n⚠️ {card.truncation_note}"
                    if card.truncation_note else "")
            self._reply(chat_id,
                        f"[{state.pane}]\n{cleaned or '(pane is blank)'}{note}")
            return
        # Prune expired result cards; raw toggle lives 1 hour.
        self._result_cards = {
            k: v for k, v in self._result_cards.items()
            if v[2] > self.clock()}
        self._result_cards[card.nonce] = (
            card, message_id, self.clock() + 3600,
            state.generation, state.pane)
        self._show_status(state)

    # -- auto-reply (watch after approved send; one card, no spam) -----

    def _cancel_auto_reply(self) -> None:
        self._auto_reply = None
        self._auto_reply_resume = None
        self._clear_activity()
        self._clear_persisted_watch()

    def _start_auto_reply(self, state: State, chat_id: int,
                          owner_id: int, baseline: str) -> None:
        now = self.clock()
        self._auto_reply = AutoReplyWatch(
            pane=state.pane or "", chat_id=chat_id, owner_id=owner_id,
            generation=state.generation,
            baseline_hash=_sha256(baseline), started=now,
            deadline=now + AUTO_REPLY_TIMEOUT_SECONDS,
            next_poll=now + AUTO_REPLY_POLL_SECONDS,
            transcript=[l for l in baseline.split("\n") if l.strip()],
            transcript_seeded=bool(baseline.strip()),
            needs_rebaseline=not baseline.strip())
        self._auto_reply_resume = None
        self._clear_activity()
        self._persist_watch()
        self.audit.record_best_effort(
            "auto_reply", outcome="watching",
            generation=state.generation, pane=state.pane)

    def _stitch_watch(self, watch: AutoReplyWatch, screen: str,
                      *, new_output: bool = True) -> None:
        """Stitch this screen into the watch transcript before lines
        scroll off. Memory-only, capped, gap/truncation labelled."""
        lines = [l for l in ui.clean_pane_text(
            sanitize_pane(screen)).split("\n") if l.strip()]
        if watch.transcript_seeded and new_output:
            # Baseline was only an anchor: drop it so a previous
            # result's verdict cannot contaminate this summary/raw.
            watch.transcript = []
            watch.transcript_seeded = False
        watch.transcript, gap = ui.stitch_lines(watch.transcript, lines)
        watch.transcript_gap = watch.transcript_gap or gap
        while (len(watch.transcript) > TRANSCRIPT_MAX_LINES
               or sum(len(l) + 1 for l in watch.transcript)
               > TRANSCRIPT_MAX_CHARS):
            watch.transcript.pop(0)
            watch.transcript_truncated = True

    def _poll_auto_reply(self) -> None:
        """Called from the poll loop (and tests). Never raises."""
        watch = self._auto_reply
        if watch is None:
            return
        now = self.clock()
        if now < watch.next_poll and now < watch.deadline:
            return
        # Re-read state: pause/unpair/pane/generation change cancels.
        try:
            state = self.store.load()
        except Exception:
            self._cancel_auto_reply()
            return
        if (not state.paired or state.paused
                or state.owner_id != watch.owner_id
                or state.chat_id != watch.chat_id
                or state.pane != watch.pane
                or state.generation != watch.generation):
            self._cancel_auto_reply()
            # Local pause/unpair/pane change noticed here: refresh
            # or clear the pinned card instead of leaving the
            # activity line pinned under a stale headline.
            self._reconcile_local_state()
            if state.paired:
                self._show_status(state, force=True)
            return
        watch.next_poll = now + AUTO_REPLY_POLL_SECONDS
        first_observation = watch.first_observation_pending
        try:
            screen = self.bridge.capture(watch.pane)
        except Exception:
            # A capture that overruns the poll interval must not
            # make the next poll due immediately (busy-looping SSH
            # captures); keep at least 1s between capture end and
            # the next poll. Single-threaded loop: no overlap.
            watch.next_poll = max(watch.next_poll,
                                  self.clock() + 1.0)
            if now >= watch.deadline:
                self._fire_auto_reply(state, watch, "timeout", "")
            return  # transient bridge failure: retry next poll
        watch.next_poll = max(watch.next_poll, self.clock() + 1.0)
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        self._record_pane_evidence(watch.pane, cleaned, now)
        digest = _sha256(cleaned)
        if watch.needs_rebaseline:
            # Baseline capture failed at send time: adopt this screen
            # as baseline rather than firing on pre-existing output.
            watch.needs_rebaseline = False
            watch.first_observation_pending = False
            watch.baseline_hash = digest
            watch.transcript = [l for l in cleaned.split("\n")
                                if l.strip()]
            watch.transcript_seeded = True
            watch.transcript_truncated = True
            watch.last_hash, watch.stable = digest, 1
            self._persist_watch()
            if now >= watch.deadline:
                self._fire_auto_reply(state, watch, "timeout", screen)
            return
        self._stitch_watch(watch, screen,
                           new_output=digest != watch.baseline_hash)
        # Status evidence (memory-only): a real observed change is
        # a new hash vs the previous poll, or first output vs the
        # baseline on a fresh watch. A resumed / kept-waiting
        # watch's first observation proves nothing about WHEN the
        # screen changed: it only anchors "no change since", the
        # activity age is unknown, and a screen that already
        # differs from the last pre-downtime hash is labelled
        # changed-while-down, never "changed 0s ago".
        prev_hash, was_changed = watch.last_hash, watch.changed
        if digest != watch.baseline_hash:
            watch.changed = True
        if watch.first_observation_pending:
            watch.first_observation_pending = False
            if watch.changed:
                # Only a diff vs the last observed screen proves
                # the change happened while down/timed out. With
                # no previous hash, timing is unknown and the
                # headline must not claim otherwise.
                watch.changed_while_down = bool(
                    prev_hash and digest != prev_hash)
                watch.last_change_at = now
                watch.change_time_known = False
                watch.last_activity = activity_line(cleaned)
                watch.last_activity_at = 0.0
                watch.activity_age_known = False
        elif (prev_hash and digest != prev_hash) or (
                not prev_hash and not was_changed
                and digest != watch.baseline_hash):
            watch.last_change_at, watch.change_time_known = now, True
            watch.changed_while_down = False
            watch.last_activity = activity_line(cleaned)
            watch.last_activity_at = now
            watch.activity_age_known = True
        elif watch.last_change_at is None and watch.changed:
            watch.last_change_at, watch.change_time_known = now, False
            if not watch.last_activity:
                watch.last_activity = activity_line(cleaned)
                watch.last_activity_at = 0.0
                watch.activity_age_known = False
        if digest == watch.last_hash:
            watch.stable += 1
        else:
            watch.last_hash, watch.stable = digest, 1
        self._persist_watch()  # restart resumes with current progress
        outcome = ui.classify_pane(cleaned)
        if now >= watch.deadline:
            # Finished while the relay was down (or exactly at the
            # deadline) is Done/Waiting/Error, not Still working.
            if watch.changed and outcome != "working":
                self._fire_auto_reply(state, watch, outcome, screen)
            else:
                self._fire_auto_reply(state, watch, "timeout", screen)
            return
        if not watch.changed:
            self._refresh_status_if_state_changed(state)
            return  # pre-existing prompt/error must not fire
        # Fast Done (speed slice): strong OpenCode idle pair fires
        # on first sight, skipping the second stable poll. Gates,
        # each closing a false-Done shape: screen actually differs
        # from the pre-send baseline (not just changed earlier and
        # reverted); watch old enough that the prompt-echo race is
        # past; not the first observation of a resumed/kept watch
        # (that screen may predate the restart -- it keeps today's
        # stability rule, so resume behaviour is unchanged); and
        # ui.opencode_idle_done's own busy/waiting vetoes. Every
        # other outcome/shape keeps two-stable.
        required_stable = AUTO_REPLY_STABLE_POLLS
        if (outcome == "done"
                and digest != watch.baseline_hash
                and not first_observation
                and now - watch.started
                >= AUTO_REPLY_FAST_DONE_MIN_SECONDS
                and ui.opencode_idle_done(cleaned)):
            required_stable = 1
        if outcome == "working" or watch.stable < required_stable:
            self._refresh_status_if_state_changed(state)
            return
        self._fire_auto_reply(state, watch, outcome, screen)

    def _fire_auto_reply(self, state: State, watch: AutoReplyWatch,
                         outcome: str, screen: str) -> None:
        # Clear before sending: at most one card, even if send fails
        # ambiguously (no duplicate-spam retry).
        self._auto_reply = None
        self._auto_reply_resume = watch if outcome == "timeout" else None
        duration = max(0.0, self.clock() - watch.started)
        if outcome == "timeout" and not screen:
            try:
                screen = self.bridge.capture(watch.pane)
            except Exception:
                screen = ""
        cleaned = ui.clean_pane_text(sanitize_pane(screen)) if screen else ""
        if screen:
            self._stitch_watch(
                watch, screen,
                new_output=_sha256(cleaned) != watch.baseline_hash)
            self._record_pane_evidence(watch.pane, cleaned)
        self._evidence_pane = watch.pane
        self._last_result = (outcome, self.clock())
        # Keep the watch's last activity (shown aged, or age
        # unknown after a resume) for idle status; memory-only
        # like the watch itself, and it expires so pane text does
        # not stay pinned in the status card indefinitely.
        self._last_activity = watch.last_activity
        self._last_activity_at = watch.last_activity_at
        self._last_activity_age_known = watch.activity_age_known
        self._last_activity_expires_at = (
            self.clock() + STATUS_ACTIVITY_TTL_SECONDS
            if watch.last_activity else 0.0)
        # Summary/raw come from the stitched transcript (periodic
        # captures), not just the final screen, so a long review's
        # grade/blockers survive scrolling. Waiting choices stay
        # bound to the exact final screen hash below.
        transcript = "\n".join(watch.transcript)
        summary_source = transcript or cleaned
        raw = ui.tail_lines(transcript, ui.RAW_TAIL_MAX) if transcript \
            else ""
        notes = []
        if watch.transcript_gap:
            notes.append("Some output scrolled between captures and "
                         "is missing from the captured output.")
        if watch.transcript_truncated:
            notes.append("Earlier output was truncated (watch "
                         "restarted or transcript cap).")
        if len(watch.transcript) > ui.RAW_TAIL_MAX:
            note = (f"Raw tail shows the latest {ui.RAW_TAIL_MAX} of "
                    f"{len(watch.transcript)} captured lines")
            if outcome == "done":
                note += f"; Full output has all {len(watch.transcript)}"
            notes.append(note + ".")
        if not transcript:
            notes.append(self._screen_truncation_note(cleaned))
        truncation = " ".join(notes)
        choices = (ui.detect_waiting_choices(cleaned)
                   if outcome == "waiting" else ())
        card = ui.ResultCard(
            pane_label=watch.pane, agent_label=self._agent_label,
            outcome=outcome,
            duration_label=f"{int(duration)}s", duration_seconds=duration,
            summary_source=summary_source,
            captured_label=datetime.fromtimestamp(
                self.clock(), timezone.utc).strftime("%H:%M UTC"),
            raw_tail_text=raw,
            raw_lines=len([l for l in raw.split("\n") if l.strip()]),
            # Done only: all captured lines, paged. Other outcomes
            # keep Raw tail (waiting choices stay screen-bound).
            full_output_text=transcript if outcome == "done" else "",
            full_lines=len(watch.transcript) if outcome == "done" else 0,
            raw_source_label="stitched captures, not scrollback",
            truncation_note=truncation,
            waiting_choices=choices)
        # Persist timeout-resume / clear finished watch before the
        # card goes out, so a restart here cannot re-fire it.
        self._persist_watch()
        # Audit before disclosure, fail-closed like /capture (F3):
        # the result card carries pane text to Telegram, so an
        # unwritable audit log suppresses the card. Watch is already
        # cleared above, so no duplicate/spam retry either.
        try:
            self.audit.record(
                "auto_reply", outcome=outcome,
                generation=state.generation, pane=watch.pane)
        except MuseTGError:
            self._auto_reply_resume = None
            self._clear_persisted_watch()
            self._show_status(state, force=True)
            return
        try:
            message_id = self._send_card(watch.chat_id, card.render())
        except Exception:
            try:
                self._reply(watch.chat_id,
                            f"{outcome} on [{watch.pane}], but the "
                            "result card failed to send; /capture to "
                            "see the pane.")
            except Exception:
                pass
            return
        if message_id is None and not hasattr(self.telegram, "send_card"):
            try:
                note = (f"\n⚠️ {truncation}" if truncation else "")
                self._reply(watch.chat_id,
                            f"{outcome}: [{watch.pane}]\n"
                            f"{ui.tail_lines(summary_source, ui.RAW_TAIL_DEFAULT)}"
                            f"{note}")
            except Exception:
                pass
            return
        self._result_cards = {
            k: v for k, v in self._result_cards.items()
            if v[2] > self.clock()}
        self._result_cards[card.nonce] = (
            card, message_id, self.clock() + 3600,
            state.generation, watch.pane)
        # Bind tappable answers only when the card actually landed
        # with buttons; a plain-text fallback offers none.
        self._waiting_answer = None
        if choices and message_id is not None:
            self._waiting_answer = PendingWaitingAnswer(
                nonce=card.nonce, choices=choices,
                choices_hash=_sha256(json.dumps(
                    [[c.label, c.text] for c in choices])),
                screen_hash=_sha256(cleaned), pane=watch.pane,
                generation=state.generation, owner_id=watch.owner_id,
                chat_id=watch.chat_id,
                expires=self.clock() + APPROVAL_TTL_SECONDS,
                message_id=message_id)
            self.audit.record_best_effort(
                "waiting_answer", outcome="offered",
                generation=state.generation, pane=watch.pane,
                message_id=message_id)
        self._show_status(state, force=True)

    def _handle_plain_text(self, state: State, chat_id: int, text: str) -> bool:
        refusal = self._validate_send_text(text)
        if refusal:
            self._reply(chat_id, refusal)
            return True
        if state.paused:
            self._reply(chat_id, "Paused. Send /resume first.")
            return True
        if not state.pane:
            self._reply(chat_id, "No pane set. Run `muse-tg set-pane <session>` on the PC.")
            return True
        if self.pending is not None and self.clock() <= self.pending.expires:
            self._reply(chat_id, "An approval is already pending. Approve or "
                                 "deny it first (it expires in 5 minutes).")
            return True
        self._cancel_auto_reply()  # new send supersedes prior watch
        self._waiting_answer = None  # manual text supersedes buttons
        # Destination check: what is foreground right now? The card
        # names it; Approve re-captures and compares (see callback).
        _screen, _cleaned, info = self._capture_foreground(
            state.pane, force=True)
        self.audit.record_best_effort(
            "foreground_check", outcome=info.kind,
            generation=state.generation, pane=state.pane)
        nonce = secrets.token_urlsafe(12)
        self.pending = PendingApproval(
            nonce=nonce, text=text, text_hash=_sha256(text),
            pane=state.pane, generation=state.generation,
            expires=self.clock() + APPROVAL_TTL_SECONDS,
            foreground_kind=info.kind, foreground_label=info.label)
        # Card nonce == daemon nonce: one binding, display from payload.
        card = ui.ApprovalCard(
            payload=text, pane_label=state.pane,
            expires_label="in 5 minutes",
            verdict=ui.produce_verdict(text), nonce=nonce,
            foreground_kind=info.kind, foreground_label=info.label)
        message_id = self._send_card(chat_id, card.render())
        if message_id is None and not hasattr(self.telegram, "send_card"):
            self._reply(
                chat_id,
                f"Type into [{state.pane}] exactly this?\n\n{text}\n\n"
                f"Foreground: {info.label} ({info.kind}). "
                "Nothing is typed until you tap Approve. Expires in 5 minutes.",
                buttons=[("Approve", f"a:{nonce}"), ("Deny", f"d:{nonce}")])
        self._approval_card, self._approval_message_id = card, message_id
        try:
            self.audit.record("approval_created", outcome="pending",
                              generation=state.generation, text=text,
                              pane=state.pane, message_id=message_id)
        except MuseTGError:
            self.pending = None
            self._resolve_approval_card(chat_id, "superseded",
                                        "(audit failed)")
            self._reply(chat_id, "Audit log not writable; approval "
                                 "discarded, nothing typed.")
            return True
        self._show_status(state)
        return True

    @staticmethod
    def _validate_send_text(text: str) -> Optional[str]:
        if not text.strip():
            return "Refusing empty text (a bare Enter approves whatever is waiting)."
        if len(text) > MAX_SEND_CHARS:
            return (f"Refusing {len(text)} chars (limit {MAX_SEND_CHARS}) so the "
                    "approval preview always shows the exact text.")
        if len(ui.escape_html(text)) > 3000:
            return ("Refusing text with too many HTML-special "
                    "characters (& < >) for the approval preview to "
                    "show the exact text; shorten it.")
        if "\n" in text or "\r" in text:
            return "Refusing multiline text: each line would execute separately."
        if _CONTROL_RE.search(text) or "\x1b" in text or "\t" in text:
            return ("Refusing terminal control characters / tab "
                    "(tab-completion would alter the approved text).")
        if any(unicodedata.category(c) == "Cf" for c in text):
            return ("Refusing Unicode format characters (bidi/zero-width) "
                    "that could make the preview misrepresent the text.")
        if text.rstrip().endswith(("\\", "`")):
            return ("Refusing trailing backslash/backtick: Enter would "
                    "become line-continuation and merge with the next send.")
        if text.lstrip().startswith("-"):
            return "Refusing flag-like text (could be parsed as backend flags)."
        return None

    # -- approval callbacks ----------------------------------------------

    def _handle_ui_callback(self, state: State, callback_id: str,
                            chat_id: int, action: str, nonce: str) -> bool:
        """Status/result card buttons. Caller already owner-checked.
        Unknown/expired nonce: toast only, no action."""
        if action == "ui":
            # nonce carries sub-action:generation (tail|pause|resume|
            # refresh). Generation binding: a tap from a status card
            # rendered before a pause/resume/unpair/pane change is
            # stale and must not act (F2) -- refresh the card instead.
            sub, sep, gen_text = nonce.rpartition(":")
            if not sep or not gen_text.isdigit() \
                    or int(gen_text) != state.generation:
                self.telegram.answer_callback(
                    callback_id, "Stale status card; refreshed.")
                self._show_status(state, force=True)
                return True
            nonce = sub
            if nonce == "tail":
                self.telegram.answer_callback(callback_id, "Capturing…")
                self._do_capture(state, chat_id)
            elif nonce == "pause":
                self.telegram.answer_callback(callback_id, "Pausing…")
                return self._handle_command(state, chat_id, "/pause", "/pause")
            elif nonce == "resume":
                self.telegram.answer_callback(callback_id, "Resuming…")
                return self._handle_command(state, chat_id, "/resume", "/resume")
            elif nonce == "refresh":
                self.telegram.answer_callback(callback_id, "Refreshed")
                self._show_status(state, force=True,
                                  capture_foreground=True)
            else:
                self.telegram.answer_callback(callback_id, "Unknown action")
            return True
        entry = self._result_cards.get(nonce)
        if entry is None or entry[2] <= self.clock():
            self._result_cards.pop(nonce, None)
            self.telegram.answer_callback(
                callback_id, ui.callback_toast(action, won=False, known=False))
            return True
        card, message_id = entry[0], entry[1]
        entry_generation = entry[3] if len(entry) > 3 else None
        entry_pane = entry[4] if len(entry) > 4 else None
        if action in ("r", "f", "rn", "rp", "w") and (
                entry_generation != state.generation
                or entry_pane != state.pane or state.paused):
            # Raw reveal / Keep waiting are bound to the security
            # state the card was created in, like status buttons.
            self.telegram.answer_callback(
                callback_id, "Stale result card; /capture first.")
            return True
        if action == "f" and (card.outcome != "done"
                              or not card.full_output_text):
            self.telegram.answer_callback(
                callback_id, "No full output on this card.")
            return True
        if action in ("rn", "rp"):
            if not (card.raw_shown or card.full_shown):
                self.telegram.answer_callback(
                    callback_id, "Open Raw tail or Full output first.")
                return True
            page = card.shown_page
            last = len(card.shown_pages()) - 1
            if (action == "rn" and page >= last) or \
                    (action == "rp" and page <= 0):
                self.telegram.answer_callback(
                    callback_id,
                    "Last page" if action == "rn" else "First page")
                return True
        if action in ("r", "f", "rn", "rp"):
            outcome = {
                "r": "raw_hide" if card.raw_shown else "raw_reveal",
                "f": "full_hide" if card.full_shown else "full_reveal",
                "rn": "output_page", "rp": "output_page",
            }[action]
            try:
                self.audit.record(
                    "capture", outcome=outcome,
                    generation=state.generation, pane=state.pane,
                    message_id=message_id)
            except MuseTGError:
                self.telegram.answer_callback(
                    callback_id, "Audit failed; output not shown.")
                return True
        if action in ("r", "f", "rn", "rp"):
            # Edit first, toast the truth: a failed edit (e.g.
            # Telegram rejects) must not leave in-memory shown/page
            # state diverged from the visible message.
            snapshot = (card.raw_shown, card.full_shown,
                        card.raw_page, card.full_page)
            if action == "r":
                rendered, toast = card.toggle_raw(), (
                    "Hide tail" if snapshot[0] else "Raw tail")
            elif action == "f":
                rendered, toast = card.toggle_full(), (
                    "Hide full" if snapshot[1] else "Full output")
            elif action == "rn":
                rendered, toast = card.raw_next(), "Next page"
            else:
                rendered, toast = card.raw_prev(), "Previous page"
            if self._edit_card_best_effort(chat_id, message_id, rendered):
                self.telegram.answer_callback(callback_id, toast)
            else:
                (card.raw_shown, card.full_shown,
                 card.raw_page, card.full_page) = snapshot
                self.telegram.answer_callback(
                    callback_id,
                    "Couldn't update the card; try /capture.")
        elif action == "noop":
            self.telegram.answer_callback(
                callback_id,
                f"{'Full output' if card.full_shown else 'Raw tail'} "
                f"page {card.shown_page + 1}/{len(card.shown_pages())}")
        elif action == "reply":
            self.telegram.answer_callback(callback_id, "Send your text")
            self._reply(chat_id, "Send text; it becomes a pending approval, "
                                 "nothing is typed until you tap Approve.")
        elif action == "w":
            watch = self._auto_reply_resume
            if card.outcome != "timeout" or watch is None \
                    or self._auto_reply is not None:
                self.telegram.answer_callback(callback_id, "No watch to resume")
            else:
                now = self.clock()
                watch.started = now
                watch.deadline = now + AUTO_REPLY_TIMEOUT_SECONDS
                watch.next_poll = now + AUTO_REPLY_POLL_SECONDS
                # Preserve last_hash (the screen at timeout): only
                # a first poll that differs from it proves output
                # changed while timed out. Resetting it would label
                # an unchanged screen as changed. Stable restarts
                # so Done still needs two identical polls.
                watch.stable = 0
                # New elapsed window: stale change/activity evidence
                # from before the timeout must not read as current,
                # including the daemon copy shown in idle status.
                # First poll after resume is age-unknown evidence:
                # output may have changed while timed out.
                watch.last_change_at = None
                watch.change_time_known = True
                watch.last_activity, watch.last_activity_at = "", 0.0
                watch.activity_age_known = True
                watch.first_observation_pending = True
                watch.changed_while_down = False
                watch.resume_reason = "keep_waiting"
                self._clear_activity()
                # Keep changed/baseline: resumed watch must still not
                # fire on the unchanged pre-send screen.
                self._auto_reply, self._auto_reply_resume = watch, None
                self._persist_watch()
                self.telegram.answer_callback(callback_id, "Still watching")
        return True

    def _close_waiting_card(self, chat_id: int, nonce: str,
                            answered_label: str = "") -> None:
        """Terminal edit: answer buttons removed, never resurrect on
        raw-tail toggle. Best-effort presentation."""
        entry = self._result_cards.get(nonce)
        if entry is None:
            return
        card, message_id = entry[0], entry[1]
        if answered_label:
            card.answered_label = answered_label
        else:
            card.waiting_choices = ()
        self._edit_card_best_effort(chat_id, message_id, card.render())

    def _handle_waiting_answer(self, state: State, callback_id: str,
                               user_id: int, chat_id: int,
                               rest: str) -> bool:
        """Tap = approval for the exact choice text, but only if the
        pane still shows the exact screen the card was bound to."""
        nonce, sep, index_text = rest.rpartition(":")
        pending = self._waiting_answer
        if (pending is None or not sep or len(index_text) > 2 \
                or not index_text.isdigit()
                or not hmac.compare_digest(
                    nonce.encode("utf-8", "replace"),
                    pending.nonce.encode())
                or int(index_text) >= len(pending.choices)):
            # Stale button from an older card must not consume the
            # current waiting answer.
            self.telegram.answer_callback(
                callback_id, "No matching waiting prompt.")
            return True
        choice = pending.choices[int(index_text)]
        self._waiting_answer = None  # single-use, consumed on match
        if self.clock() > pending.expires:
            self.audit.record_best_effort(
                "waiting_answer", outcome="expired",
                generation=state.generation, text=choice.text,
                pane=pending.pane)
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id, "Waiting prompt expired; /capture first.")
            return True
        fresh = self.store.load()
        if (not fresh.paired or fresh.owner_id != user_id
                or fresh.chat_id != chat_id or fresh.paused
                or fresh.generation != pending.generation
                or fresh.pane != pending.pane
                or pending.owner_id != user_id
                or pending.chat_id != chat_id
                or self.pending is not None):
            self.audit.record_best_effort(
                "waiting_answer", outcome="invalidated",
                generation=fresh.generation, text=choice.text,
                pane=pending.pane)
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id,
                "Answer invalidated by a state change; nothing typed.")
            return True
        # Stale-screen recheck: exact cleaned-screen hash + same
        # detected choices, immediately before typing.
        try:
            screen = self.bridge.capture(pending.pane)
        except Exception:
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id, "Capture failed; nothing typed. /capture first.")
            return True
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        fresh_choices = ui.detect_waiting_choices(cleaned)
        if (not hmac.compare_digest(_sha256(cleaned), pending.screen_hash)
                or not hmac.compare_digest(
                    _sha256(json.dumps(
                        [[c.label, c.text] for c in fresh_choices])),
                    pending.choices_hash)):
            self.audit.record_best_effort(
                "waiting_answer", outcome="stale_screen",
                generation=fresh.generation, text=choice.text,
                pane=pending.pane)
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id,
                "Screen changed (stale card); nothing typed. /capture first.")
            return True
        # Destination guard (defence in depth): a waiting answer must
        # never land in a shell prompt, even if detection offered it.
        if ui.classify_foreground(cleaned).kind == "shell":
            self.audit.record_best_effort(
                "waiting_answer", outcome="shell_foreground",
                generation=fresh.generation, text=choice.text,
                pane=pending.pane)
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id,
                "Pane is at a shell prompt; nothing typed. /capture first.")
            return True
        try:
            self.audit.record(
                "waiting_answer", outcome="approved_intent",
                generation=fresh.generation, text=choice.text,
                pane=pending.pane,
                message_id=pending.message_id)  # fail-closed
        except MuseTGError:
            self._close_waiting_card(chat_id, pending.nonce)
            self.telegram.answer_callback(
                callback_id, "Audit failed; nothing typed.")
            return True
        try:
            self.bridge.send(pending.pane, choice.text)
        except Exception as exc:
            self.audit.record_best_effort(
                "waiting_answer", outcome="failed_or_uncertain",
                generation=fresh.generation, text=choice.text,
                pane=pending.pane)
            self._close_waiting_card(chat_id, pending.nonce)
            self._notify_best_effort(
                callback_id, chat_id, "Send failed or uncertain.",
                f"Answer send failed or uncertain ({type(exc).__name__}). "
                "Do not resend; /capture first to see the pane state.")
            return True
        self.audit.record_best_effort(
            "waiting_answer", outcome="delivered",
            generation=fresh.generation, text=choice.text,
            pane=pending.pane)
        self._close_waiting_card(chat_id, pending.nonce, choice.label)
        # Re-watch from the pre-answer screen so the next done /
        # waiting / error card pushes itself.
        self._start_auto_reply(fresh, chat_id, user_id, cleaned)
        try:
            self.telegram.answer_callback(callback_id, "Typed. Watching…")
        except Exception:
            pass
        self._show_status(fresh, force=True)
        return True

    def _warn_override(self, pending: PendingApproval, chat_id: int,
                       callback_id: str, info: ui.ForegroundInfo,
                       generation: int) -> None:
        """Arm the explicit override: nothing typed yet, pending
        retained (same expiry), owner must tap Send anyway knowing
        the destination. Deny on the warning uses the same nonce."""
        pending.override_warned_kind = info.kind
        pending.override_warned_label = info.label
        self.audit.record_best_effort(
            "approval", outcome="override_required",
            generation=generation, text=pending.text, pane=pending.pane)
        if info.kind == "shell":
            destination = (f"Pane is at {info.label} (shell prompt), "
                           "not an agent UI. This text would run as "
                           "a shell command:")
        else:
            destination = ("Foreground is unknown — cannot tell what "
                           "will receive this text:")
        try:
            self._reply(
                chat_id,
                f"⚠️ Nothing typed yet. {destination}\n\n{pending.text}\n\n"
                "Tap Send anyway only if that destination is intended.",
                buttons=[(f"⚠️ Send anyway to {info.label}",
                          f"o:{pending.nonce}"),
                         ("🚫 Deny", f"d:{pending.nonce}")])
        except Exception:
            # Owner never saw the warning: disarm, next Approve
            # re-warns. An unseen override must never be tappable.
            pending.override_warned_kind = None
            pending.override_warned_label = ""
            try:
                self.telegram.answer_callback(
                    callback_id, "Warning failed to send; nothing typed.")
            except Exception:
                pass
            return
        try:
            self.telegram.answer_callback(
                callback_id, "Destination warning — nothing typed yet.")
        except Exception:
            pass

    def _deliver_approved(self, fresh: State, pending: PendingApproval,
                          chat_id: int, user_id: int, callback_id: str,
                          baseline: str, *, override: bool) -> bool:
        try:
            self.audit.record(
                "approval",
                outcome="override_approved_intent" if override
                else "approved_intent",
                generation=fresh.generation, text=pending.text,
                pane=pending.pane)  # fail-closed before typing
        except MuseTGError:
            self._resolve_approval_card(chat_id, "superseded",
                                        "(audit failed)")
            self._notify_best_effort(
                callback_id, chat_id, "Audit failed; nothing typed.",
                "Audit log not writable; nothing typed. Fix the "
                "audit log, then send the text again.")
            self._show_status(fresh, force=True)
            return True
        try:
            self.bridge.send(pending.pane, pending.text)
        except Exception as exc:
            # Delivery may be partial/uncertain (bridge exit 5
            # semantics): never blind-retry, capture first.
            self.audit.record_best_effort(
                "send", outcome="failed_or_uncertain",
                generation=fresh.generation, text=pending.text,
                pane=pending.pane)
            self._resolve_approval_card(
                chat_id, "approved", "(send failed/uncertain)")
            self._notify_best_effort(
                callback_id, chat_id, "Send failed or uncertain.",
                f"Send failed or uncertain ({type(exc).__name__}). "
                "Do not resend; /capture first to see the pane state.")
            self._show_status(fresh, force=True)
            return True
        self.audit.record_best_effort(
            "send", outcome="delivered", generation=fresh.generation,
            text=pending.text, pane=pending.pane)
        edited = self._resolve_approval_card(chat_id, "approved")
        self._start_auto_reply(fresh, chat_id, user_id, baseline)
        try:
            self.telegram.answer_callback(callback_id, "Typed. Watching…")
        except Exception:
            pass
        if not edited:
            self._reply(chat_id,
                        f"Typed into [{pending.pane}]. Watching; result card will follow.")
        self._show_status(fresh, force=True)
        return True

    def _handle_callback(self, state: State, callback: dict) -> bool:
        callback_id = callback.get("id")
        sender = callback.get("from")
        message = callback.get("message")
        data = callback.get("data")
        if not isinstance(callback_id, str) or not isinstance(sender, dict) \
                or not isinstance(message, dict) or not isinstance(data, str):
            return True
        ids = self._sender({**message, "from": sender})
        if ids is None:
            return True
        user_id, chat_id = ids
        if not state.paired or user_id != state.owner_id or chat_id != state.chat_id:
            self._audit_refused(state, user_id)
            return True
        action, _, nonce = data.partition(":")
        if action == "ans":
            return self._handle_waiting_answer(
                state, callback_id, user_id, chat_id, nonce)
        if action in ("ui", "r", "f", "rn", "rp", "noop", "reply", "w"):
            return self._handle_ui_callback(
                state, callback_id, chat_id, action, nonce)
        pending = self.pending
        if pending is None or action not in ("a", "d", "e", "o") or not hmac.compare_digest(
                nonce.encode("utf-8", "replace"), pending.nonce.encode()):
            # Stale button from chat history must not destroy the
            # current pending approval.
            self.telegram.answer_callback(callback_id, "No matching pending approval.")
            return True
        if action == "o" and pending.override_warned_kind is None:
            # Override button without a prior destination warning
            # (stale/forged) never sends and does not consume.
            self.telegram.answer_callback(
                callback_id, "No destination warning to override.")
            return True
        if self.clock() > pending.expires:
            self.pending = None
            self.audit.record("approval", outcome="expired",
                              generation=state.generation, text=pending.text,
                              pane=pending.pane)
            self._resolve_approval_card(chat_id, "expired")
            self.telegram.answer_callback(callback_id, "Approval expired; send the text again.")
            self._show_status(state, force=True)
            return True
        if action == "e":
            self.pending = None
            # Edit never mutates the pending payload: consume it, mark
            # superseded, next plain text creates a fresh approval/hash.
            self.audit.record("approval", outcome="superseded_for_edit",
                              generation=state.generation, text=pending.text,
                              pane=pending.pane)
            self._resolve_approval_card(chat_id, "superseded", "(edit)")
            self.telegram.answer_callback(
                callback_id, ui.callback_toast("e", won=True, known=True))
            self._reply(chat_id, "Send replacement text; it becomes a new "
                                 "pending approval.")
            self._show_status(state, force=True)
            return True
        if action == "d":
            self.pending = None
            self.audit.record("approval", outcome="denied",
                              generation=state.generation, text=pending.text,
                              pane=pending.pane)
            edited = self._resolve_approval_card(chat_id, "denied")
            self.telegram.answer_callback(callback_id, "Denied. Nothing typed.")
            if not edited:
                self._reply(chat_id, "Denied. Nothing typed.")
            self._show_status(state, force=True)
            return True
        # Approve/override: re-read state immediately before typing
        # so a local pause/unpair/pane-change since the preview wins.
        fresh = self.store.load()
        if (not fresh.paired or fresh.owner_id != user_id
                or fresh.chat_id != chat_id or fresh.paused
                or fresh.generation != pending.generation
                or fresh.pane != pending.pane
                or not hmac.compare_digest(_sha256(pending.text), pending.text_hash)):
            self.pending = None
            self.audit.record("approval", outcome="invalidated",
                              generation=fresh.generation, text=pending.text,
                              pane=pending.pane)
            self._resolve_approval_card(chat_id, "superseded", "(invalidated)")
            self.telegram.answer_callback(
                callback_id, "Approval invalidated by a state change; nothing typed.")
            return True
        # Destination guard: re-capture foreground at tap time.
        # Agent UI always receives; a shell receives in one tap only
        # when the card already named that shell AND the text is
        # shaped like an intentional shell command. Prose to a
        # shell, a foreground that changed to a shell since the
        # preview, and unknown/capture-failure all require the
        # second explicit override tap.
        _screen, baseline, info = self._capture_foreground(
            pending.pane, force=True)
        if action == "a":
            needs_override = (
                info.kind == "unknown"
                or (info.kind == "shell"
                    and (pending.foreground_kind != "shell"
                         or not ui.looks_like_shell_command(pending.text))))
            if needs_override:
                self._warn_override(pending, chat_id, callback_id, info,
                                    fresh.generation)
                self._show_status(fresh, force=True)
                return True
        else:  # override tap: destination must match the warning
            warned_kind = pending.override_warned_kind
            warned_label = pending.override_warned_label
            if info.kind != "agent" and (
                    info.kind != warned_kind
                    or (info.kind == "shell" and info.label != warned_label)):
                self._warn_override(pending, chat_id, callback_id, info,
                                    fresh.generation)
                self._show_status(fresh, force=True)
                return True
        # Single-use: consume before typing, incl. send failure.
        self.pending = None
        return self._deliver_approved(
            fresh, pending, chat_id, user_id, callback_id, baseline,
            override=(action == "o"))

    def _notify_best_effort(self, callback_id: str, chat_id: int,
                            toast: str, message: str) -> None:
        """After typing, a Telegram notification failure must not crash
        the daemon or make the owner think nothing was typed."""
        for notify in (lambda: self.telegram.answer_callback(callback_id, toast),
                       lambda: self._reply(chat_id, message)):
            try:
                notify()
            except Exception:
                pass

    # -- poll loop ---------------------------------------------------------

    def _effective_poll_timeout(self, poll_timeout: int) -> int:
        """Long-poll seconds for this loop iteration.

        While watching, wake when the next watch poll is due
        (capped at 5s, floored at 1s) instead of always sleeping
        a full 5s long-poll and stacking capture time on top --
        that made the real watch cadence poll-interval + capture
        + long-poll. An overdue poll still waits 1s, so a capture
        that overran its interval cannot busy-loop the loop.
        Status retries keep the 5s cap; idle keeps poll_timeout.
        Updates arriving mid-long-poll return immediately either
        way, so this only bounds watch/status latency."""
        if self._auto_reply is not None:
            remaining = self._auto_reply.next_poll - self.clock()
            whole = int(remaining)
            ceil = whole + (1 if remaining > whole else 0)
            return max(1, min(poll_timeout, 5, ceil))
        if self._status_clear_retries or self._status_refresh_retry_at:
            return min(poll_timeout, 5)
        return poll_timeout

    def run_forever(self, poll_timeout: int = 30) -> int:
        lock = FileLock(self.store.home / "daemon.lock")
        try:
            lock.acquire()
        except MuseTGError:
            raise MuseTGError(
                "another muse-tg daemon is already running; refusing to "
                "start a second poller") from None
        try:
            start_generation = self.store.load().generation
            self._drop_pending_with_retry()
            self.offset = 0  # see __init__: persisted offsets go deaf
            self.startup_reconcile()
            backoff = 1.0
            while True:
                try:
                    if self.store.load().stop_generation > start_generation:
                        print("muse-tg: local stop requested; stopping.",
                              file=sys.stderr)
                        return 0
                except MuseTGError:
                    pass  # corrupt state fails closed elsewhere
                if self.token_path is not None and not self.token_path.exists():
                    print("muse-tg: stored token deleted (logout); stopping.",
                          file=sys.stderr)
                    return 0
                try:
                    # Shorten long-poll while auto-reply watching
                    # (or a status clear/refresh retry is pending)
                    # so cards/retries are not delayed by a 30s poll.
                    effective = self._effective_poll_timeout(poll_timeout)
                    updates = self.telegram.get_updates(self.offset, effective)
                    backoff = 1.0
                except TelegramError as exc:
                    if exc.code in (401, 409):
                        raise MuseTGError(
                            f"{exc} -- fatal: "
                            + ("token revoked/invalid; re-run `muse-tg login`."
                               if exc.code == 401 else
                               "another poller owns this bot.")) from None
                    delay = exc.retry_after or backoff
                    print(f"muse-tg: {exc}; retrying in {delay:.0f}s",
                          file=sys.stderr)
                    self.sleeper(delay)
                    backoff = min(backoff * 2, 60.0)
                    continue
                except MuseTGError as exc:
                    print(f"muse-tg: {exc}; retrying in {backoff:.0f}s",
                          file=sys.stderr)
                    self.sleeper(backoff)
                    backoff = min(backoff * 2, 60.0)
                    continue
                for update in updates:
                    try:
                        if not self.handle_update(update):
                            return 0
                    except Exception as exc:  # per-update isolation
                        print(f"muse-tg: update failed "
                              f"({type(exc).__name__}); continuing",
                              file=sys.stderr)
                try:
                    self._poll_auto_reply()
                except Exception:
                    pass  # watch is best-effort; never kill the daemon
                try:
                    self._maybe_refresh_status()
                except Exception:
                    pass  # status ages are best-effort, never fatal
                if self._status_mgr is not None:
                    try:
                        self._status_mgr.tick()
                    except Exception:
                        pass  # status edit retry next poll; never fatal
        finally:
            lock.release()


# ---------------------------------------------------------------------------
# Local CLI (identity steps stay local: login prompt, pair code, unpair)
# ---------------------------------------------------------------------------

def _load_token(args: argparse.Namespace, home: Path) -> str:
    if getattr(args, "token_prompt", False):
        token = getpass.getpass("Bot token (hidden, memory only): ").strip()
        if not _TOKEN_RE.match(token):
            raise MuseTGError("that does not look like a BotFather token")
        return token
    return TokenStore(home).load()


def _verify_bot(telegram: TelegramClient, expected: Optional[str]) -> str:
    username = str(telegram.get_me()["username"])
    if expected and username.lower() != expected.lstrip("@").lower():
        raise MuseTGError(
            f"token belongs to @{username}, not @{expected.lstrip('@')}; refusing")
    return username


def _daemon_running(home: Path) -> bool:
    """True when the singleton daemon lock is held by another process."""
    lock = FileLock(home / "daemon.lock")
    try:
        lock.acquire()
    except MuseTGError:
        return True
    lock.release()
    return False


def _spawn_detached(home: Path, rex_bin: Optional[str],
                    server: Optional[str]) -> int:
    """Start `muse-tg run` detached; return pid once its lock is held.

    The child is a new process group/session so closing the terminal
    (or an SSH session) does not kill it. Output appends to
    daemon.log in the state home. Raises MuseTGError with the log
    tail when the child exits before taking the daemon lock.
    """
    home.mkdir(parents=True, exist_ok=True)
    log_path = home / "daemon.log"
    argv = [sys.executable, "-m", "muse_tg", "--home", str(home), "run"]
    if rex_bin:
        argv += ["--rex-bin", rex_bin]
    if server:
        argv += ["--server", server]
    kwargs: dict = {"stdin": subprocess.DEVNULL, "close_fds": True}
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            # Break out of the parent job object (SSH sessions kill
            # their tree on close; detached alone does not escape).
            | 0x01000000)  # CREATE_BREAKAWAY_FROM_JOB
    else:
        kwargs["start_new_session"] = True
    with open(log_path, "ab") as log:
        try:
            proc = subprocess.Popen(argv, stdout=log,
                                    stderr=subprocess.STDOUT, **kwargs)
        except OSError:
            if sys.platform != "win32":
                raise
            # Job object forbids breakaway: retry without it. The
            # daemon then still survives terminal close, just not
            # necessarily an SSH session teardown.
            kwargs["creationflags"] &= ~0x01000000
            proc = subprocess.Popen(argv, stdout=log,
                                    stderr=subprocess.STDOUT, **kwargs)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = ""
            try:
                tail = log_path.read_bytes()[-2000:].decode(
                    "utf-8", "replace").strip()
            except OSError:
                pass
            raise MuseTGError(
                f"daemon exited during startup (code {proc.returncode}); "
                f"log tail: {tail or '(empty)'}")
        if _daemon_running(home):
            return proc.pid
        time.sleep(0.2)
    raise MuseTGError(
        f"daemon did not take its lock within 10s; check {log_path}")


def _run_setup(home: Path, *, expect_username: Optional[str] = None,
               rex_bin: Optional[str] = None,
               server: Optional[str] = None,
               mock_bridge: bool = False,
               input_fn: Callable[[str], str] = input,
               bridge=None, main_fn=None) -> int:
    """Guided first-run setup. Every mutating step delegates to the
    existing subcommand via main_fn, so login/pair/set-pane/start
    security logic exists exactly once. Idempotent: done steps are
    reported and skipped. Identity steps (token paste, pair-code
    send) stay the user's; the token is only ever read by the
    login subcommand's hidden prompt."""
    if main_fn is None:
        main_fn = main
    store = StateStore(home)
    base = ["--home", str(home)]

    def step(argv: list, what: str) -> None:
        rc = main_fn(base + argv)
        if rc != 0:
            raise MuseTGError(
                f"setup stopped at {what}; fix the error above, then "
                "re-run `muse-tg setup` (done steps are skipped)")

    print("muse-tg setup: doctor -> login -> pane -> pair -> start. "
          "Safe to re-run; done steps are skipped.")
    # 1. Bridge/Rex reachable.
    if bridge is None:
        bridge = MockBridge() if mock_bridge else RexBridge(rex_bin, server)
    try:
        report = bridge.doctor()
    except Exception as exc:
        raise MuseTGError(
            f"bridge doctor failed ({exc}); install Rex Server and "
            "muse-rex-bridge, then re-run `muse-tg setup`. "
            "Manual check: `muse-tg doctor`") from exc
    if not report.get("ok"):
        hints = "; ".join(str(h) for h in report.get("hints") or [])
        raise MuseTGError(
            "Rex/bridge not reachable: "
            f"{report.get('error') or 'doctor not ok'}"
            + (f" Hints: {hints}" if hints else "")
            + " Fix that, then re-run `muse-tg setup`. "
              "Manual check: `muse-tg doctor`")
    print(f"[ok] Rex reachable (version {report.get('version')})")

    # 2. Login only when no stored token.
    state = store.load()
    if TokenStore(home).stored:
        print(f"[skip] token already stored"
              + (f" for @{state.bot_username}" if state.bot_username else "")
              + "; `muse-tg logout` + `muse-tg login` to switch bots")
    else:
        username = (expect_username or state.bot_username or "").strip()
        if not username:
            print("Create a bot with @BotFather in Telegram if you "
                  "have not, enable two-step verification on your "
                  "Telegram account, and keep the token private.")
            username = input_fn("Bot username (e.g. my_bot): ").strip()
        username = username.lstrip("@")
        if not username:
            raise MuseTGError(
                "no bot username given; re-run `muse-tg setup "
                "--expect-username your_bot_username`")
        step(["login", "--expect-username", username], "login")
        state = store.load()

    # 3. Pane: keep an existing pin, else pick from live sessions.
    state = store.load()
    if state.pane:
        print(f"[skip] pane already pinned: {state.pane} "
              "(`muse-tg set-pane <session-id>` to change)")
    else:
        try:
            sessions = bridge.sessions()
        except Exception as exc:
            raise MuseTGError(
                f"could not list Rex sessions ({exc}); create one "
                "with `rex new scratch`, or set it manually: "
                "`muse-tg set-pane <session-id>` (ids from "
                "`muse-rex sessions`), then re-run `muse-tg setup`"
            ) from exc
        usable = [x for x in sessions if isinstance(x, dict)
                  and isinstance(x.get("session_id"), str)
                  and _TARGET_RE.match(x["session_id"])]
        if not usable:
            raise MuseTGError(
                "no Rex sessions found; create a scratch session "
                "first (`rex new scratch`), then re-run "
                "`muse-tg setup`")
        print("Rex sessions:")
        for i, sess in enumerate(usable, 1):
            print(f"  {i}. {sanitize_pane(str(sess.get('label') or '(no label)'))[:80]}"
                  f"  {sess['session_id']}")
        choice = input_fn(
            "Pick a session number (scratch pane first): ").strip()
        pane = None
        if choice.isdigit() and 1 <= int(choice) <= len(usable):
            pane = usable[int(choice) - 1]["session_id"]
        elif choice in [x["session_id"] for x in usable]:
            pane = choice
        if pane is None:
            raise MuseTGError(
                f"invalid choice {choice!r}; re-run `muse-tg setup` "
                "and pick a listed number, or set it manually: "
                "`muse-tg set-pane <session-id>`")
        step(["set-pane", pane], "set-pane")
        state = store.load()

    # 4. Pair only when unpaired. --force: running setup is the
    # explicit intent to replace any stale live code.
    state = store.load()
    if state.paired:
        print("[skip] already paired "
              "(`muse-tg unpair` locally to re-pair)")
    else:
        step(["pair", "--force"], "pair")

    # 5. Resume a paired-but-paused state, then start detached.
    state = store.load()
    if state.paired and state.paused:
        step(["resume"], "resume")
    if _daemon_running(home):
        print("[skip] daemon already running")
    else:
        start_argv = ["start"]
        if rex_bin:
            start_argv += ["--rex-bin", rex_bin]
        if server:
            start_argv += ["--server", server]
        step(start_argv, "start")
    state = store.load()
    if state.paired:
        print("Setup complete. Send /status to your bot in Telegram.")
    else:
        print("Setup complete. Now send the /start code above to "
              "your bot in Telegram (Telegram Web lets you "
              "copy-paste it), then /status and /capture.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse-tg",
        description="Telegram front door to one Rex pane via "
                    "muse-rex-bridge. Read README security model first.")
    parser.add_argument("--version", action="version",
                        version=f"muse-tg {__version__}")
    parser.add_argument("--home", default=None,
                        help="state directory (default ~/.muse-tg, env MUSE_TG_HOME)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser(
        "setup", help="guided first-run setup (doctor, login, pane, "
                      "pair, start); safe to re-run")
    p_setup.add_argument("--expect-username", default=None,
                         help="bot username for the login step")
    p_setup.add_argument("--rex-bin", default=None)
    p_setup.add_argument("--server", default=None,
                         help="Rex server selector for the bridge")
    p_setup.add_argument("--mock-bridge", action="store_true",
                         help="canned bridge for demos/tests")
    p_login = sub.add_parser(
        "login", help="store the bot token (hidden prompt, DPAPI on Windows)")
    p_login.add_argument("--expect-username", default=None,
                         help="refuse unless the token belongs to this bot, "
                              "e.g. your_bot_username")

    p_pair = sub.add_parser(
        "pair", help="print a one-time pairing code (10 min, single use)")
    p_pair.add_argument("--force", action="store_true",
                        help="replace an existing pairing code")

    p_pane = sub.add_parser("set-pane", help="choose the one Rex session/pane")
    p_pane.add_argument("pane")

    sub.add_parser("status", help="show pairing/pane/pause state (no secrets)")
    sub.add_parser("pause", help="block typing locally (kill switch, part 1)")
    sub.add_parser("resume", help="allow typing again locally")
    sub.add_parser("unpair", help="revoke the paired Telegram account locally")
    sub.add_parser("logout", help="delete the stored token blob")

    p_audit = sub.add_parser("audit", help="show hash-only audit entries")
    p_audit.add_argument("--limit", type=int, default=20)

    p_doctor = sub.add_parser("doctor", help="check token, state and bridge")
    p_doctor.add_argument("--token-prompt", action="store_true")
    p_doctor.add_argument("--mock-bridge", action="store_true")
    p_doctor.add_argument("--rex-bin", default=None)
    p_doctor.add_argument("--server", default=None)

    p_start = sub.add_parser(
        "start", help="start the daemon detached (survives terminal close)")
    p_start.add_argument("--rex-bin", default=None)
    p_start.add_argument("--server", default=None,
                         help="Rex server selector for the bridge")
    sub.add_parser("stop", help="stop the daemon locally and stay paused")
    p_run = sub.add_parser("run", help="run the daemon in the foreground")
    p_run.add_argument("--token-prompt", action="store_true",
                       help="prompt for the token, memory only (non-Windows)")
    p_run.add_argument("--mock-bridge", action="store_true",
                       help="canned pane; sends are recorded, not typed")
    p_run.add_argument("--rex-bin", default=None)
    p_run.add_argument("--server", default=None,
                       help="Rex server selector for the bridge "
                            "(ssh://user@host or https://rex.<tailnet>.ts.net)")
    return parser


def _save_preserving_bookkeeping(store: StateStore, state: State,
                                 *, preserve_status_ids: bool = True
                                 ) -> None:
    """CLI save that merges daemon status bookkeeping in.

    Bookkeeping saves (status card id, pending clears) do not bump
    the generation, so the generation check in StateStore.save
    cannot see them: a CLI command saving a copy loaded before
    the daemon recorded a pending clear would silently drop it.
    Reload and merge that bookkeeping in when only bookkeeping
    moved (same base generation); a real concurrent security
    change still fails the generation check in save(). This
    narrows the clobber window to the milliseconds between the
    reload and the save -- a bookkeeping save landing inside
    that window can still be overwritten -- it does not close
    it entirely."""
    try:
        fresh = store.load()
    except Exception:
        fresh = None
    if fresh is not None and \
            fresh.generation == state._base_generation:
        merged = list(fresh.pending_status_clears)
        for pair in state.pending_status_clears:
            if pair not in merged:
                merged.append(pair)
        if preserve_status_ids:
            state.status_message_id = fresh.status_message_id
            state.status_chat_id = fresh.status_chat_id
        elif fresh.status_message_id is not None:
            # Caller drops the status ids (unpair): a card the
            # daemon recorded after the CLI reload must become a
            # pending clear, not vanish with its id.
            card_chat = fresh.status_chat_id \
                if fresh.status_chat_id is not None else fresh.chat_id
            if card_chat is not None:
                pair = (card_chat, fresh.status_message_id)
                if pair not in merged:
                    merged.append(pair)
        state.pending_status_clears = merged[-500:]
    store.save(state)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    home = Path(args.home).expanduser() if args.home else default_home()
    store = StateStore(home)
    audit = AuditLog(home)
    try:
        state = store.load()

        if args.command == "setup":
            return _run_setup(home,
                              expect_username=args.expect_username,
                              rex_bin=args.rex_bin, server=args.server,
                              mock_bridge=args.mock_bridge)

        if args.command == "login":
            token = getpass.getpass("Bot token from @BotFather (hidden): ").strip()
            expected = args.expect_username or state.bot_username
            username = _verify_bot(TelegramClient(token), expected)
            # Reload: the prompt + network call above can take minutes;
            # never save the stale copy over a local unpair/pause.
            state = store.load()
            if state.bot_username and username.lower() != state.bot_username.lower():
                if state.paired:
                    raise MuseTGError(
                        f"token belongs to @{username} but pairing is bound "
                        f"to @{state.bot_username}; run `muse-tg unpair` "
                        "locally before switching bots")
            TokenStore(home).save(token)
            state.bot_username = username
            _save_preserving_bookkeeping(store, state)
            audit.record_best_effort("login", outcome="token_stored",
                                     generation=state.generation)
            print(f"Token for @{username} stored (DPAPI-encrypted, this "
                  "Windows user only). Next: `muse-tg set-pane <session>`, "
                  "then `muse-tg pair`, then `muse-tg run`.")
            return 0

        if args.command == "logout":
            TokenStore(home).clear()
            audit.record_best_effort("logout", outcome="token_deleted",
                                     generation=state.generation)
            print("Stored token deleted. A running daemon notices within "
                  "one poll cycle and stops. Revoke the token in "
                  "@BotFather too if it may have leaked.")
            return 0

        if args.command == "pair":
            state = store.load()  # fresh: daemon bookkeeping/security
            if state.paired:
                raise MuseTGError(
                    "already paired; run `muse-tg unpair` locally first")
            if state.pairing_hash and time.time() <= state.pairing_expires \
                    and not args.force:
                raise MuseTGError(
                    "a pairing code is already live; use --force to replace it")
            code = secrets.token_urlsafe(9)
            state.pairing_hash = _sha256(code)
            state.pairing_expires = time.time() + PAIRING_TTL_SECONDS
            state.pairing_attempts = 0
            state.bump()
            audit.record("pair", outcome="code_issued",
                         generation=state.generation)
            _save_preserving_bookkeeping(store, state)
            print("Start the daemon (`muse-tg start`) if it is not running, "
                  "then send this to your bot in Telegram within 10 minutes:")
            print(f"  /start {code}")
            print("Single use. Anyone with this code can pair until it is "
                  "used or expires -- do not share it.")
            return 0

        if args.command == "set-pane":
            state = store.load()  # fresh: daemon bookkeeping/security
            pane = args.pane.strip()
            if not _TARGET_RE.match(pane):
                raise MuseTGError(
                    "invalid pane/session target (bridge charset: letters, "
                    "digits and _. : @ / - ; prefer the session_id from "
                    "`muse-rex sessions` over a reusable label)")
            state.pane = pane
            state.bump()  # invalidates any pending approval
            audit.record("set_pane", outcome="pane_set",
                         generation=state.generation, pane=pane)
            _save_preserving_bookkeeping(store, state)
            print(f"Pane set to {pane!r}. Pending approvals invalidated. "
                  "Tip: a session_id pins one pane; a label can be reused "
                  "by a recreated session.")
            return 0

        if args.command == "status":
            print(f"bot: @{state.bot_username}" if state.bot_username
                  else "bot: (not logged in)")
            print(f"token stored: {TokenStore(home).stored}")
            print(f"paired: {state.paired}")
            if state.paired:
                print(f"owner_id: {state.owner_id}  chat_id: {state.chat_id}")
            print(f"pane: {state.pane or '(not set)'}")
            print(f"paused: {state.paused}")
            print(f"generation: {state.generation}")
            print(f"daemon running: {_daemon_running(home)}")
            return 0

        if args.command in ("pause", "resume", "unpair"):
            # Fresh copy: unpair must preserve the CURRENT card id
            # as a pending clear, and no CLI save may clobber
            # daemon bookkeeping recorded since main() loaded.
            state = store.load()
            if args.command == "pause":
                state.paused = True
            elif args.command == "resume":
                if not state.paired:
                    raise MuseTGError("not paired; nothing to resume")
                state.paused = False
            else:
                # Preserve the pinned card's ids as a pending
                # clear (ids only): the daemon clears it on the
                # next poll cycle or at startup, retrying with
                # backoff, instead of the activity line staying
                # pinned in the unpaired chat indefinitely.
                if state.status_message_id is not None:
                    card_chat = state.status_chat_id \
                        if state.status_chat_id is not None \
                        else state.chat_id
                    if card_chat is not None:
                        pair = (card_chat, state.status_message_id)
                        if pair not in state.pending_status_clears:
                            state.pending_status_clears.append(pair)
                            del state.pending_status_clears[:-500]
                state.owner_id = state.chat_id = None
                state.status_message_id = None
                state.status_chat_id = None
                state.pairing_hash = None
                state.paused = True
            state.bump()
            if args.command == "resume":
                audit.record(args.command, outcome="resume_local",
                             generation=state.generation, pane=state.pane)
                _save_preserving_bookkeeping(store, state)
            else:  # pause/unpair: persist first, audit best-effort
                if args.command == "unpair":
                    state.pairing_expires = 0.0
                    state.pairing_attempts = 0
                # Unpair intentionally drops the status ids (the
                # card is a pending clear now): merge pending
                # clears, do not resurrect the ids.
                _save_preserving_bookkeeping(
                    store, state,
                    preserve_status_ids=args.command != "unpair")
                audit.record_best_effort(
                    args.command, outcome=f"{args.command}_local",
                    generation=state.generation, pane=state.pane)
            print(f"{args.command} applied (generation {state.generation}). "
                  "A running daemon picks this up on the next update and "
                  "re-checks immediately before typing.")
            return 0

        if args.command == "audit":
            for entry in audit.tail(args.limit):
                print(json.dumps(entry, sort_keys=True))
            return 0

        if args.command == "doctor":
            print(f"home: {home}")
            print(f"token stored: {TokenStore(home).stored}")
            print(f"paired: {state.paired}  pane: {state.pane or '(not set)'}"
                  f"  paused: {state.paused}")
            if state.paired:
                print(f"owner_id: {state.owner_id}  chat_id: {state.chat_id}")
            if TokenStore(home).stored or args.token_prompt:
                username = _verify_bot(
                    TelegramClient(_load_token(args, home)), state.bot_username)
                print(f"telegram: @{username} reachable")
            if args.mock_bridge:
                print("bridge: mock")
                return 0
            report = RexBridge(args.rex_bin, args.server).doctor()
            print(f"bridge: ok={report.get('ok')} "
                  f"version={report.get('version')} "
                  f"error={report.get('error')}")
            return 0 if report.get("ok") else 2

        if args.command == "start":
            if not TokenStore(home).stored:
                raise MuseTGError(
                    "no stored token; run `muse-tg login` first "
                    "(detached start needs DPAPI storage)")
            if _daemon_running(home):
                raise MuseTGError(
                    "daemon already running; `muse-tg status` shows state, "
                    "`muse-tg stop` stops it")
            state = store.load()
            if state.stop_generation:
                state.stop_generation = 0
                _save_preserving_bookkeeping(store, state)
            pid = _spawn_detached(home, args.rex_bin, args.server)
            audit.record_best_effort("daemon", outcome="start_detached",
                                     generation=state.generation,
                                     pane=state.pane)
            print(f"muse-tg daemon started detached (pid {pid}); "
                  f"log: {home / 'daemon.log'}. "
                  f"Paired: {state.paired}, paused: {state.paused}. "
                  "`muse-tg stop` stops it and stays paused.")
            return 0

        if args.command == "stop":
            state = store.load()
            was_running = _daemon_running(home)
            state.paused = True
            state.bump()
            state.stop_generation = state.generation
            _save_preserving_bookkeeping(store, state)
            audit.record_best_effort("kill", outcome="stop_local",
                                     generation=state.generation,
                                     pane=state.pane)
            print("Stop requested and paused (generation "
                  f"{state.generation}). "
                  + ("The daemon exits within one poll cycle."
                     if was_running else
                     "No daemon was running; state stays paused."))
            return 0

        if args.command == "run":
            telegram = TelegramClient(_load_token(args, home))
            username = _verify_bot(telegram, state.bot_username)
            state = store.load()  # prompt/network may have taken minutes
            if state.bot_username is None:
                state.bot_username = username
                _save_preserving_bookkeeping(store, state)
            bridge: Bridge = MockBridge() if args.mock_bridge else RexBridge(
                args.rex_bin, args.server)
            print(f"muse-tg running for @{username} "
                  f"(pane={state.pane or '(not set)'}, paired={state.paired}, "
                  f"paused={state.paused}). Ctrl+C stops. "
                  "Queued messages are dropped at startup.")
            audit.record("daemon", outcome="started",
                         generation=state.generation, pane=state.pane)
            token_path = None if args.token_prompt else TokenStore(home).path
            try:
                return Daemon(store, audit, telegram, bridge,
                              token_path=token_path).run_forever()
            except KeyboardInterrupt:
                try:
                    state = store.load()
                    state.paused = True
                    state.bump()
                    _save_preserving_bookkeeping(store, state)
                except MuseTGError:
                    pass
                print("\nmuse-tg stopped and paused; /resume or "
                      "`muse-tg resume` after restart to type again.")
                return 0

    except MuseTGError as exc:
        print(f"muse-tg: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
