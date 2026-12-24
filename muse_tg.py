#!/usr/bin/env python3
"""muse-tg: Telegram front door to one Rex pane, approval-gated.

Stack: Telegram (phone) -> this daemon (Windows PC, long polling, no
public port) -> muse-rex-bridge guard/audit -> Rex Server pane.
Muse (or any supervisor) can still watch the same pane via the bridge.

Ruthless MVP scope: ONE paired owner, ONE private chat, ONE pane,
foreground daemon only. No topics, no multi-agent, no service install,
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

__version__ = "0.1.0"

PAIRING_TTL_SECONDS = 600          # 10 minutes
PAIRING_MAX_ATTEMPTS = 5
APPROVAL_TTL_SECONDS = 300         # 5 minutes
MESSAGE_MAX_AGE_SECONDS = 300      # queued-while-offline messages die
MESSAGE_MAX_FUTURE_SECONDS = 120   # clock-skew allowance
MAX_SEND_CHARS = 1500              # preview must show the exact text
MAX_CAPTURE_CHARS = 3000           # Telegram message limit is 4096
CAPTURE_COOLDOWN_SECONDS = 5.0
REFUSED_AUDIT_MIN_INTERVAL = 60.0  # stranger spam must not fill the disk
AUTO_REPLY_POLL_SECONDS = 10.0     # capture poll while watching a send
AUTO_REPLY_TIMEOUT_SECONDS = 600.0  # then one honest still-working card
AUTO_REPLY_STABLE_POLLS = 2        # same screen twice before firing
STARTUP_NOTICE_MIN_INTERVAL = 300.0  # crash-loop must not spam notices
FOREGROUND_CAPTURE_MIN_INTERVAL = 5.0  # status refresh capture throttle
TRANSCRIPT_MAX_LINES = 400         # stitched watch transcript cap
TRANSCRIPT_MAX_CHARS = 30000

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
    last_startup_notice_at: float = 0.0  # restart-notice throttle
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
            "last_startup_notice_at": self.last_startup_notice_at,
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
        for key in ("generation", "offset", "pairing_attempts"):
            if req_int(key) < 0:
                raise MuseTGError(f"state field {key} is corrupt")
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
            last_startup_notice_at=float(notice_at),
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
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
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
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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
               message_id: Optional[int] = None) -> None:
        entry = {
            "ts": _now_iso(), "event": event, "outcome": outcome,
            "generation": generation,
        }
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
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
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
        self._crypt32 = ctypes.windll.crypt32
        self._kernel32 = ctypes.windll.kernel32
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
        in_blob = self._blob(len(data),
                             ctypes.cast(ctypes.create_string_buffer(data, len(data)),
                                         ctypes.POINTER(ctypes.c_char)))
        entropy_buf = ctypes.create_string_buffer(self._ENTROPY, len(self._ENTROPY))
        entropy = self._blob(len(self._ENTROPY),
                             ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = self._blob()
        func = getattr(self._crypt32, func_name)
        if func_name == "CryptProtectData":
            ok = func(ctypes.byref(in_blob), ctypes.c_wchar_p("muse-tg bot token"),
                      ctypes.byref(entropy), None, None,
                      self._UI_FORBIDDEN, ctypes.byref(out_blob))
        else:
            ok = func(ctypes.byref(in_blob), None, ctypes.byref(entropy),
                      None, None, self._UI_FORBIDDEN, ctypes.byref(out_blob))
        if not ok:
            raise MuseTGError(f"{func_name} failed; token not stored/read")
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
        blob = self._get_protector().protect(token.encode("utf-8"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(
            f"token.dpapi.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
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

    def get_updates(self, offset: int, timeout: int = 30) -> list[dict]:
        result = self._call("getUpdates", {
            "offset": offset, "timeout": timeout,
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
                and now - self._last_foreground_at
                < FOREGROUND_CAPTURE_MIN_INTERVAL):
            return None, "", self._last_foreground
        try:
            screen = self.bridge.capture(pane)
        except Exception:
            info = ui.ForegroundInfo("unknown", "unknown")
            self._last_foreground, self._last_foreground_at = info, now
            return None, "", info
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        info = ui.classify_foreground(cleaned)
        self._last_foreground, self._last_foreground_at = info, now
        self._last_pane_class = ui.classify_pane(cleaned)
        return screen, cleaned, info

    @staticmethod
    def _hhmm(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime(
            "%H:%M UTC")

    def _status_detail_lines(self, state: State) -> list[str]:
        """Agent/watch/foreground lines: busy vs idle vs done must be
        distinguishable from Telegram without a manual capture."""
        lines: list[str] = []
        now = self.clock()
        if self._auto_reply is not None:
            watch = self._auto_reply
            lines.append(
                f"Agent: thinking (watching since "
                f"{self._hhmm(watch.started)}, "
                f"{int(max(0.0, now - watch.started))}s elapsed)")
            lines.append("Watch: watching for result card")
        elif self._auto_reply_resume is not None:
            lines.append("Agent: still working at last check "
                         "(watch timed out)")
            lines.append("Watch: timed out — Keep waiting on result card")
        elif self._waiting_answer is not None:
            lines.append("Agent: waiting for your answer")
            lines.append("Watch: none (waiting prompt open)")
        elif self._last_pane_class == "working":
            lines.append(
                f"Agent: busy (pane showed working at "
                f"{self._hhmm(self._last_foreground_at)}; no watch)")
            lines.append("Watch: none")
        elif self._last_result is not None:
            outcome, at = self._last_result
            lines.append(
                f"Agent: idle · last result {outcome} {self._hhmm(at)}")
            lines.append("Watch: none")
        else:
            lines.append("Agent: idle (no watch)")
            lines.append("Watch: none")
        if self._last_foreground is not None:
            info = self._last_foreground
            label = ("agent UI" if info.kind == "agent"
                     else info.label if info.kind == "shell"
                     else "unknown")
            lines.append(
                f"Foreground: {label} "
                f"(checked {self._hhmm(self._last_foreground_at)})")
        else:
            lines.append("Foreground: not checked yet")
        if self.pending is not None:
            lines.append("Pending approval: yes"
                         if now <= self.pending.expires
                         else "Pending approval: expired")
        if self._watch_persist_failed:
            lines.append("Watch persistence: FAILED (restart may "
                         "lose the watch)")
        return lines

    def _status_card(self, state: State) -> ui.Card:
        if state.paused:
            pane_state = ui.PaneState.PAUSED
        elif (self.pending is not None
              and self.clock() <= self.pending.expires) \
                or self._waiting_answer is not None:
            pane_state = ui.PaneState.WAITING
        elif self._auto_reply is not None:
            pane_state = ui.PaneState.WORKING
        else:
            pane_state = ui.PaneState.IDLE
        return ui.render_status_card(
            pane_label=state.pane or "(no pane)",
            agent_label=self._agent_label, state=pane_state,
            updated_label=datetime.fromtimestamp(
                self.clock(), timezone.utc).strftime("%H:%M UTC"),
            paused=state.paused,
            generation=state.generation,
            detail_lines=tuple(self._status_detail_lines(state)))

    def _show_status(self, state: State, *, force: bool = False,
                     create_if_missing: bool = False,
                     capture_foreground: bool = False) -> None:
        """Create/pin or edit the pinned status card; persist its id.
        Best-effort: a Telegram UI failure must not break commands.
        Creation only on pair//status so a fresh status message never
        buries a just-sent approval/result card."""
        if not state.paired:
            return
        if not create_if_missing and self._status_mgr is None \
                and state.status_message_id is None:
            return
        if capture_foreground and state.pane:
            # Derived label only; throttled inside. Audit best-effort:
            # status must answer even if the audit disk is full.
            self.audit.record_best_effort(
                "status_foreground", outcome="checked",
                generation=state.generation, pane=state.pane)
            self._capture_foreground(state.pane)
        try:
            if self._status_mgr is None or \
                    self._status_mgr.chat_id != state.chat_id:
                transport = _StatusTransport(self.telegram)
                self._status_mgr = ui.StatusCardManager(
                    transport, state.chat_id, clock=self.clock)
                if state.status_message_id is not None:
                    self._status_mgr.message_id = state.status_message_id
            try:
                self._status_mgr.show(self._status_card(state),
                                      force=force)
            except Exception as exc:
                if "message to edit not found" not in str(exc).lower() \
                        and "message_id_invalid" not in str(exc).lower():
                    raise
                # Pinned card was deleted: recreate + re-pin once.
                self._status_mgr.message_id = None
                self._status_mgr._pinned = False
                self._status_mgr._last_card = None
                self._status_mgr.show(self._status_card(state),
                                      force=True)
            if self._status_mgr.message_id != state.status_message_id:
                fresh = self.store.load()
                fresh.status_message_id = self._status_mgr.message_id
                self.store.save(fresh)
        except Exception:
            pass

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
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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
                transcript_truncated=True)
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

    def startup_reconcile(self) -> None:
        """After drop-pending at startup: resume/report the persisted
        watch and tell the owner queued messages were dropped, so
        silence is never ambiguous. Best-effort, never raises, and
        notice-throttled so a crash loop cannot spam."""
        try:
            state = self.store.load()
        except Exception:
            return
        watch, resume, corrupt = self._load_persisted_watch()
        if not state.paired:
            if watch is not None or corrupt:
                self._clear_persisted_watch()  # unpaired while down
            return
        notice: Optional[str] = None
        must_report = False  # lost/corrupt: never throttled away
        resume_card_watch: Optional[AutoReplyWatch] = None
        if watch is not None and not corrupt:
            valid = (not state.paused
                     and state.owner_id == watch.owner_id
                     and state.chat_id == watch.chat_id
                     and state.pane == watch.pane
                     and state.generation == watch.generation)
            if valid and resume:
                self._auto_reply_resume = watch
                resume_card_watch = watch
                notice = ("Relay restarted. Previous watch had timed "
                          "out; a fresh Keep waiting card follows. "
                          "Messages sent while it was down were "
                          "dropped — resend if needed.")
            elif valid:
                self._auto_reply = watch
                notice = (f"Relay restarted — watch resumed (started "
                          f"{self._hhmm(watch.started)}); result card "
                          "will follow. Messages sent while it was "
                          "down were dropped — resend if needed.")
            else:
                self._clear_persisted_watch()
                must_report = True
                notice = ("Relay restarted — previous watch was lost "
                          "(state changed while it was down); "
                          "/capture to see the pane. Messages sent "
                          "while it was down were dropped — resend "
                          "if needed.")
            self.audit.record_best_effort(
                "auto_reply",
                outcome="resumed" if valid else "lost_on_restart",
                generation=state.generation, pane=state.pane)
        elif corrupt:
            self._clear_persisted_watch()
            must_report = True
            notice = ("Relay restarted — previous watch record was "
                      "corrupt and dropped; /capture to see the pane. "
                      "Messages sent while it was down were dropped "
                      "— resend if needed.")
        else:
            notice = ("Relay restarted. Messages sent while it was "
                      "down were dropped — resend if needed.")
        now = self.clock()
        if not must_report and now - state.last_startup_notice_at \
                < STARTUP_NOTICE_MIN_INTERVAL:
            return  # crash-loop throttle (watch already resumed above)
        try:
            self._reply(state.chat_id, notice)
        except Exception:
            return
        if resume_card_watch is not None:
            self._send_resume_card(state, resume_card_watch)
        try:
            fresh = self.store.load()
            fresh.last_startup_notice_at = now
            self.store.save(fresh)
            state = fresh
        except Exception:
            pass
        self._show_status(state, force=True)

    def _drop_pending_with_retry(self) -> None:
        """Drop queued updates at startup, retrying transient
        Telegram failures with backoff instead of exiting into a
        supervisor crash loop. 401/409 stay fatal."""
        backoff = 1.0
        while True:
            try:
                self.telegram.delete_webhook_drop_pending()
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
        state.owner_id, state.chat_id = user_id, chat_id
        state.pairing_hash = None
        state.pairing_attempts = 0
        state.paused = False
        state.bump()
        self.audit.record("pair", outcome="paired",
                          generation=state.generation, user_id=user_id)
        self.store.save(state)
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
            detail = "\n".join(self._status_detail_lines(state))
            self._reply(chat_id,
                        f"paired: yes\npane: {state.pane or '(not set)'}\n"
                        f"paused: {state.paused}\n"
                        f"{detail}\n"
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
            self._resolve_approval_card(chat_id, "superseded", "(unpaired)")
            self._status_mgr = None
            self._result_cards.clear()
            state.owner_id = state.chat_id = None
            state.status_message_id = None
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
        self._last_foreground = ui.classify_foreground(cleaned)
        self._last_foreground_at = self.clock()
        self._last_pane_class = ui.classify_pane(cleaned)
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
            return
        watch.next_poll = now + AUTO_REPLY_POLL_SECONDS
        try:
            screen = self.bridge.capture(watch.pane)
        except Exception:
            if now >= watch.deadline:
                self._fire_auto_reply(state, watch, "timeout", "")
            return  # transient bridge failure: retry next poll
        cleaned = ui.clean_pane_text(sanitize_pane(screen))
        self._last_foreground = ui.classify_foreground(cleaned)
        self._last_foreground_at = now
        self._last_pane_class = ui.classify_pane(cleaned)
        digest = _sha256(cleaned)
        if watch.needs_rebaseline:
            # Baseline capture failed at send time: adopt this screen
            # as baseline rather than firing on pre-existing output.
            watch.needs_rebaseline = False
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
        if digest != watch.baseline_hash:
            watch.changed = True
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
            return  # pre-existing prompt/error must not fire
        if outcome == "working" or watch.stable < AUTO_REPLY_STABLE_POLLS:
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
            self._last_foreground = ui.classify_foreground(cleaned)
            self._last_foreground_at = self.clock()
            self._last_pane_class = ui.classify_pane(cleaned)
        self._last_result = (outcome, self.clock())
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
                         "is missing from the raw tail.")
        if watch.transcript_truncated:
            notes.append("Earlier output was truncated (watch "
                         "restarted or transcript cap).")
        if len(watch.transcript) > ui.RAW_TAIL_MAX:
            notes.append(
                f"Raw tail shows the latest {ui.RAW_TAIL_MAX} of "
                f"{len(watch.transcript)} captured lines.")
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
        if action in ("r", "rn", "rp", "w") and (
                entry_generation != state.generation
                or entry_pane != state.pane or state.paused):
            # Raw reveal / Keep waiting are bound to the security
            # state the card was created in, like status buttons.
            self.telegram.answer_callback(
                callback_id, "Stale result card; /capture first.")
            return True
        if action in ("r", "rn", "rp"):
            try:
                self.audit.record(
                    "capture", outcome="raw_reveal",
                    generation=state.generation, pane=state.pane,
                    message_id=message_id)
            except MuseTGError:
                self.telegram.answer_callback(
                    callback_id, "Audit failed; raw tail not shown.")
                return True
        if action == "r":
            self.telegram.answer_callback(
                callback_id, "Hide tail" if card.raw_shown else "Raw tail")
            self._edit_card_best_effort(chat_id, message_id, card.toggle_raw())
        elif action in ("rn", "rp"):
            self.telegram.answer_callback(
                callback_id,
                "Next page" if action == "rn" else "Previous page")
            self._edit_card_best_effort(
                chat_id, message_id,
                card.raw_next() if action == "rn" else card.raw_prev())
        elif action == "noop":
            self.telegram.answer_callback(
                callback_id,
                f"Raw tail page {card.raw_page + 1}/{len(card.raw_pages())}")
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
                watch.last_hash, watch.stable = "", 0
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
        if action in ("ui", "r", "rn", "rp", "noop", "reply", "w"):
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

    def run_forever(self, poll_timeout: int = 30) -> int:
        lock = FileLock(self.store.home / "daemon.lock")
        try:
            lock.acquire()
        except MuseTGError:
            raise MuseTGError(
                "another muse-tg daemon is already running; refusing to "
                "start a second poller") from None
        try:
            self._drop_pending_with_retry()
            self.offset = 0  # see __init__: persisted offsets go deaf
            self.startup_reconcile()
            backoff = 1.0
            while True:
                if self.token_path is not None and not self.token_path.exists():
                    print("muse-tg: stored token deleted (logout); stopping.",
                          file=sys.stderr)
                    return 0
                try:
                    # Shorten long-poll while auto-reply watching so
                    # result cards are not delayed by a 30s poll.
                    effective = (min(poll_timeout, 5)
                                 if self._auto_reply is not None
                                 else poll_timeout)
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    home = Path(args.home).expanduser() if args.home else default_home()
    store = StateStore(home)
    audit = AuditLog(home)
    try:
        state = store.load()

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
            store.save(state)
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
            store.save(state)
            print("Start the daemon (`muse-tg run`) if it is not running, "
                  "then send this to your bot in Telegram within 10 minutes:")
            print(f"  /start {code}")
            print("Single use. Anyone with this code can pair until it is "
                  "used or expires -- do not share it.")
            return 0

        if args.command == "set-pane":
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
            store.save(state)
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
            return 0

        if args.command in ("pause", "resume", "unpair"):
            if args.command == "pause":
                state.paused = True
            elif args.command == "resume":
                if not state.paired:
                    raise MuseTGError("not paired; nothing to resume")
                state.paused = False
            else:
                state.owner_id = state.chat_id = None
                state.status_message_id = None
                state.pairing_hash = None
                state.paused = True
            state.bump()
            if args.command == "resume":
                audit.record(args.command, outcome="resume_local",
                             generation=state.generation, pane=state.pane)
                store.save(state)
            else:  # pause/unpair: persist first, audit best-effort
                if args.command == "unpair":
                    state.pairing_expires = 0.0
                    state.pairing_attempts = 0
                store.save(state)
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

        if args.command == "run":
            telegram = TelegramClient(_load_token(args, home))
            username = _verify_bot(telegram, state.bot_username)
            state = store.load()  # prompt/network may have taken minutes
            if state.bot_username is None:
                state.bot_username = username
                store.save(state)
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
                    store.save(state)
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
