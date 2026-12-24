# Senior review — muse-tg MVP (2026-12-21, historical)

> Dated record of the MVP review. Test counts and live-run items
> below are as of 2026-12-21 and partly superseded (UI cards,
> auto-reply, waiting buttons, and relay dogfood landed 2026-12-22;
> home-PC DPAPI daemon dogfood is still pending). README is current.

Verdict was **FIX-FIRST** (no unauthenticated-typing hole in the core
flow). All must-fixes were applied the same session; 36 offline tests
passed then. Nothing pushed anywhere; no token was used.

## Fixed

- **M1 State races / singleton:** stale-generation saves are refused
  (load records base generation; check+replace under a short
  interprocess lock, unique tmp files), `login`/`run` reload after
  prompt+network, and a daemon lock refuses a second poller.
- **M2 Audit ordering:** pause/kill/unpair/logout persist first with
  best-effort audit (disk-full cannot block the kill switch);
  send/capture/resume stay audit-first fail-closed. Per-update
  exception isolation; post-typing notifications best-effort.
- **M3 Offset deafness:** offset is in-memory, reset after
  `deleteWebhook(drop_pending=True)` at startup (Telegram randomizes
  update ids after a week idle). 401/409 fatal, 429 honors
  `retry_after`.
- **M4 Pairing:** Telegram unpair clears pairing hash/expiry/attempts;
  wrong codes get silence; `status`/`doctor`/paired-reply show
  owner/chat ids. Attempt-burn DoS documented.
- **M5 Stale buttons:** pending consumed only on nonce match;
  non-ASCII callback data cannot crash comparison.
- **M6 Preview exactness:** tab, Unicode Cf/bidi, and trailing
  backslash/backtick refused; Cf stripped from captures.
- **M7 Kill-switch truth:** README states only local unpair, stopping
  the daemon, or BotFather revoke actually revoke the phone; pause
  is phone-reversible; logout stops a running daemon within one poll;
  Ctrl+C leaves the daemon paused.
- **M8 UTF-16 caps:** capture/send truncation counts UTF-16 units;
  capture errors are type-only like send errors.
- **M9 Bot swap:** `login` verifies against the stored username and
  refuses switching bots while paired.
- **M10 Pane binding:** `set-pane` mirrors bridge target charset and
  steers to session_id pinning; label-reuse/focus/context TOCTOU
  documented as residuals.
- Plus: `/send <text>` escape hatch for agent slash-commands, DPAPI
  explicit ctypes signatures + atomic token save, doctor exit code,
  bool-id and corrupt-state tightening, bridge dependency capped <1.0.

## Still unproven (first live run on Chris's PC must exercise)

1. DPAPI token store/load round-trip on Windows.
2. `deleteWebhook` + long polling against a real bot.
3. Scratch-pane `/capture` + approve/deny typing via Rex Server.
4. `pip install .` (bridge floor is now >=0.10.0) on the PC.

## Accepted residuals

Telegram bot chats are not E2E encrypted; paired-account compromise
is a terminal keyboard; token compromise is full bot control
(BotFather revoke is the kill switch); same-Windows-user malware can
DPAPI-decrypt and rewrite state; unpair during the bridge send cannot
recall typed text; pane content can social-engineer the approver.
Market verdict from earlier scout stands: personal/portfolio flagship,
not a marketplace product.
