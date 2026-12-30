# muse-tg

**Telegram front door to one Rex pane — nothing typed without your Approve tap.**

> **Alpha, niche by design.** Personal/portfolio software for Windows
> Rex Server users, not a supported product. Token storage is
> Windows-only (DPAPI). Dogfooded live on the author's Windows PC
> (DPAPI login, pairing, approved sends, waiting-answer buttons,
> pause/resume, daemon restart) — still alpha: test on a scratch
> pane first.

```
Telegram on your phone
  -> muse-tg daemon (your Windows PC, long polling, no public port)
  -> muse-rex-bridge guard + hash-only audit
  -> Rex Server pane (OpenCode/DeepSeek, pi, any terminal program)
```

Muse (or any supervisor) can watch the same pane through
[muse-rex-bridge](https://github.com/cmaguire001/muse-rex-bridge) while
you steer from Telegram. This exists because
[rex-tg](https://github.com/arrokh/rex-tg) is macOS-only and links only
pi/Claude Code/Codex; Rex Server runs on Windows, and this daemon is the
Windows-side Telegram layer for it. It is deliberately smaller than
rex-tg: **one paired owner, one private chat, one pane, foreground
daemon (foreground or detached).** No topics, no multi-agent queue,
no service install.

## How a send works

1. You message the bot any text, e.g. `y` or a prompt for your agent.
2. The bot replies with an approval card: the exact text, a
   display-only supervisor verdict (🟢/🟡/🔴, never gates typing), the
   pane **foreground** (shell prompt / agent UI / unknown), and
   **Approve / Deny / Edit** buttons — the Approve button names the
   destination ("send to PowerShell" vs "send to agent"). Nothing
   has been typed yet. Edit discards the pending text; your next
   message becomes a fresh approval — the payload is never mutated
   in place.
3. Approve re-captures the pane and types through muse-rex-bridge
   (which re-validates the target and text and writes its own audit
   entry). Destination guard: prose headed for a shell prompt, a
   foreground that changed to a shell since the preview, and an
   unknown foreground (including capture failure) do **not** type on
   Approve — they arm a warning and need a second explicit
   **Send anyway** tap naming that destination. An intentional shell
   command (e.g. `opencode.cmd run ...`) into a shell the card
   already named, and any text into an agent UI, types in one tap.
   The card edits in place to its terminal state. Deny, expiry
   (5 min), pause, unpair, kill, pane change, or daemon restart all
   discard the pending approval.
4. Auto-reply: after an approved send the daemon watches the pane
   (capture poll every 5s, screen must change from the pre-send
   baseline and be stable twice -- except the strong OpenCode
   idle model-line + footer pair, which fires Done on the first
   poll that sees it once the watch is 10s old, with no busy or
   waiting marker in the tail) and pushes ONE result card
   unprompted — done (shell prompt returned), waiting ([y/n]/menu),
   error, or still-working after 10 minutes (Keep waiting resumes).
   Pause/kill/unpair/a new message cancels the watch. The watch is
   persisted in `watch.json` with no pane/message text (pane label, owner/chat ids, hashes, timestamps): a daemon/relay
   restart resumes it silently (a timed-out watch gets a fresh
   Keep waiting card) or reports it lost. Plain restarts send no
   Telegram message; only real-loss reports ping: a lost/corrupt
   watch, or owner messages/taps that were queued while the relay
   was down and dropped unexecuted at startup (the queue is peeked
   at without acking or executing anything, counted, and reported
   in one ping with no message text; an empty or strangers-only
   queue stays silent). A watch that finished while the relay
   was down fires Done on the first poll after restart, not Still
   working. Periodic captures are stitched into a
   memory-only transcript before lines scroll off, so a long
   review's grade/blockers survive in the summary and raw tail;
   gaps/truncation are labelled, never silent. A Done card also
   carries a Full output toggle paging through every captured
   transcript line (Raw tail stays the latest 100); full output is
   still bounded by the transcript cap and any gap/restart
   truncation stays labelled on the card. No passive mirroring
   beyond this single post-send watch.
5. Waiting-answer buttons: a waiting card whose prompt is a [y/n]
   question or a numbered menu at the screen tail carries tappable
   choices (Yes/No, or `1 · label` rows). The tap is the approval
   for that exact text (`y`/`n`/digit) — single-use, 5-minute
   expiry, bound to nonce + exact screen hash + choices hash +
   pane + generation + owner/chat. Before typing, state is re-read
   and the pane re-captured: any screen change, pause/kill/unpair,
   pane/generation change, or a manual message superseding it means
   nothing is typed. After a delivered answer the watch restarts,
   so the next result card pushes itself. Ambiguous screens (a
   numbered findings list, a stale [y/n] above a shell prompt) get
   no buttons; type + approve manually instead.

A pinned status card (created on pair or `/status`, edited in place)
leads with one honest headline — waiting for your answer, working
(output changed Xs ago), quiet (no output change for 90s+; thinking
or stuck), agent busy (interrupt hint on screen), a waiting prompt
on screen, a shell prompt with partial input (sends would append),
idle only at a bare shell prompt or a genuine agent input box,
approval pending, paused, or foreground unknown — with the
evidence under it:
foreground in plain words, one truncated last-activity line with
its age (or "age unknown" after a restart/Keep waiting;
memory-only, never persisted, audited before disclosure like
`/capture`, and expired off the card about 5 minutes after the
watch finishes — the expiry edit lands on the next poll/refresh
cycle, and a failed edit (e.g. Telegram 429) is retried with
backoff while the daemon runs and refreshed on restart, so the
line can stay pinned longer if Telegram keeps refusing edits;
unpair/pause and owner/pane changes — including local CLI
pause/unpair/set-pane, noticed on the next poll cycle, and local
unpair while the daemon was down, whose card ids are preserved
(ids only) and cleared at startup — clear or refresh it, with
failed clear edits likewise persisted and retried across restart
and re-pair until an edit lands; `/kill` refreshes it before
stopping, but a failed kill refresh is not a persisted clear —
it relies on the startup refresh after restart, so the line
can stay pinned while the daemon is down), and the last result.
Pinning is best-effort and never blocks a status edit; a deleted
pinned card (pin/edit not-found) is recreated. While a watch runs the card refreshes on state
changes and at most every 30s for the ages. Tail/Pause/Resume/Refresh
buttons are bound to the state generation they were rendered for — a
tap from a card rendered before a pause/resume/unpair/pane change is
stale and does nothing but refresh the card. `/status` also replies
in chat with the same headline/evidence, then a Details section
(paired/pane/paused/generation; the pinned card edits in place and
is easy to miss).
Unpair/kill stay typed commands, never one-tap buttons. `/capture`
returns a summary card with a Raw tail toggle (screen, not
scrollback) and is always labelled "last screen only — earlier
output may have scrolled off"; long raw output pages with
Prev/Next instead of being truncated away.

Commands: `/status`, `/capture` (pane screen, sanitized), `/pause`,
`/resume`, `/kill` (stop daemon, stay paused), `/unpair yes`, `/help`.
Use `/send <text>` to type agent slash-commands like `/compact`.

## Setup (Windows PC)

Prereqs: Python 3.9+, Rex Server running with a session you can name,
a Telegram account with two-step verification on, and a bot from
@BotFather. Keep the bot token private — it is pasted only into the
hidden local prompt below, never into chat, argv, env, or a file.

```powershell
pipx install muse-tg   # or: pip install muse-tg
muse-tg setup          # doctor -> login -> pane -> pair -> start
```

`setup` is guided and safe to re-run: it checks Rex is reachable,
asks for your bot username and token (hidden prompt) only if no
token is stored, lists your Rex sessions to pick the pane, prints
the one-time pair code, and starts the daemon detached. Done steps
are skipped; a failed step stops with the exact fix and re-running
resumes. Identity steps stay yours: pasting the token locally and
sending the pair code from your Telegram account.

Manual sequence (same steps, no wizard; from a checkout use
`pip install .` instead of the pipx line):

```powershell
muse-tg doctor
muse-tg login --expect-username your_bot_username   # hidden token prompt
muse-tg set-pane <rex-session-id>   # id preferred over reusable label
muse-tg pair        # prints a one-time /start code (10 min)
muse-tg start       # detached daemon; survives terminal close
muse-tg stop        # local stop; stays paused
# muse-tg run       # foreground alternative; Ctrl+C stops/pauses
```

Then in Telegram, send `/start <code>` to your bot, then `/status`,
`/capture`, and a harmless text like `echo hello` (approve it, then
`/capture` again). First test against a scratch pane, not real work.
Two friction notes from dogfooding: hand-typing the 12-character
pairing code on a phone is error-prone — Telegram Web on the PC lets
you copy-paste the whole `/start <code>` line — and `echo ...` into
a shell prompt deliberately needs the second **Send anyway** tap,
because `echo` is not on the shell-command allowlist (prose like
"echo the finding back" must not type into a shell on one tap).

State lives in `~/.muse-tg/` (`state.json` — pairing/pane/generation
plus pinned-card and pending-clear chat/message ids, no pane text —
`audit.jsonl`, `token.dpapi`, plus `watch.json` (no pane/message
text) while a watch is live). The token blob is Windows DPAPI-encrypted for your
Windows user; copying it elsewhere does not decrypt it. On
non-Windows there is no token storage: `muse-tg run --token-prompt`
keeps it in memory for that run only.

Local controls, usable while the daemon runs:
`muse-tg start`, `muse-tg stop`, `muse-tg pause`, `muse-tg unpair`,
`muse-tg logout`. `start` spawns the daemon detached (new process
group/session, output appended to `~/.muse-tg/daemon.log`), refuses
when a daemon already holds the singleton lock, and fails loud with
the log tail if the child exits during startup. `stop` pauses and
requests exit within one poll cycle. `muse-tg status` reports
whether the daemon lock is held. The daemon
re-reads state on every update, on each poll cycle (so local
pause/unpair/set-pane clears or refreshes the pinned status card),
and again immediately before typing,
and only one daemon may run at a time.

**What actually revokes the phone** (kill-switch truth): local
`muse-tg unpair`, stopping the daemon, or revoking the token in
@BotFather. `pause` is only a typing block and the paired phone can
`/resume` it, so pause does not lock out a compromised Telegram
account. `logout` deletes the stored token and a running daemon
notices within one poll cycle and stops. Ctrl+C stops the daemon
and leaves it paused.

## Security model — read this first

- **Telegram bot chats are not end-to-end encrypted.** Pane captures
  you request are visible to Telegram. Do not point this at panes
  handling secrets, and treat the paired Telegram account as a
  terminal keyboard: whoever holds it (plus an Approve tap) can type
  into the pane. Two-step verification on the Telegram account is
  part of the security model, not a suggestion.
- **Pairing:** one-time code, 10-minute expiry, 5 attempts, stored
  only as a SHA-256 hash, generated locally. First pairing wins;
  re-pairing requires local `muse-tg unpair` first. No live code (or a
  wrong code) = the bot is silent to everyone. Attempts are global,
  so a stranger who finds the bot during the 10-minute window can
  burn all 5 and kill the code — annoying, not a breach; generate a
  fresh code locally. Verify who paired with `muse-tg status`
  (owner/chat ids are printed locally).
- **Owner-only:** updates must come from the paired user in the
  paired private chat. Groups, channels, bots, forwards, edited
  messages, and messages queued while the daemon was offline
  (older than 5 minutes; pending updates are also dropped at startup)
  are ignored. Strangers get silence, not an error that confirms the
  bot is alive.
- **Approval binding:** pending text lives in memory only, bound to a
  single-use nonce, its SHA-256, the pane, and a state generation
  counter that bumps on pause/resume/unpair/kill/pane-change/pairing.
  Approval re-reads state from disk immediately before typing, so a
  local pause/unpair wins over an in-flight Approve tap. Residual,
  stated honestly: an unpair landing *during* the bridge send itself
  cannot recall text already typed — capture the pane to see state.
- **Refusals mirror and extend the bridge:** empty, multiline,
  control-character, tab (tab-completion would alter the approved
  text), Unicode format/bidi characters (preview spoofing),
  trailing backslash/backtick (line-continuation), flag-like,
  over-1500-char text, and text whose HTML-escaped form cannot fit
  the approval card are refused (the preview always shows the
  exact text, foreground warning included). A failed/uncertain send is never blind-retried; the bot
  tells you to `/capture` first. Approval binds the pane *target*:
  pin a session_id, because a label can be reused by a recreated
  session, focus can move inside a session, and pane context can
  change between preview and Approve — the destination guard above
  re-captures foreground at Approve and requires an override tap
  for prose-to-shell, changed-to-shell, and unknown foregrounds,
  but classification is heuristic: `/capture` before approving
  anything consequential.
- **Audit:** hash-only JSONL in `~/.muse-tg/audit.jsonl` plus the
  bridge's own send audit. No message or pane text is ever logged.
  Typing, `/capture`, auto-reply result cards, and raw/full-output reveals
  fail closed if the audit log is not writable (nothing typed /
  card suppressed, never sent unaudited). Internal foreground and
  status captures disclose derived labels (shell/agent/watch state)
  to the paired owner chat only, audited best-effort so `/status`
  still answers. The one exception with pane text is the truncated
  last-activity line from watch polls, shown in `/status` and
  auto-edited into the pinned status card (state changes + at most
  every 30s while a watch runs): that disclosure is audited
  fail-closed when the line is included in a status render/reply
  (hash-only `status_activity` record; if audit fails the line is
  suppressed and the headline still answers; a coalesced
  tick-flush or recreate of an already-audited card reuses the
  coalesce-time audit instead of re-auditing), the line itself
  is memory-only (never in
  `watch.json`, state, or audit), it expires off the card about
  5 minutes after the watch finishes (next poll/refresh cycle;
  failed expiry/clear edits are retried with backoff while the
  daemon runs, clear retries are persisted as chat/message ids
  only and survive restart and re-pair, and a card whose edits
  Telegram keeps refusing stays pinned until an edit lands), and
  unpair/kill/pause and owner/pane changes clear or refresh the
  card.
  `audit.jsonl` is still sensitive-ish local data: it holds pane
  labels and hashes of short texts.
- **Token:** hidden prompt only, DPAPI blob at rest, never in argv /
  env / plaintext / logs / errors. `login` verifies via `getMe` that
  the token belongs to the expected bot before storing it; `run`
  re-verifies against the stored username. If the token may have
  leaked, revoke it in @BotFather — that is the real kill switch for
  the bot itself.
- **No inbound surface:** long polling only. No webhook, no listening
  port, nothing to expose through Tailscale or a firewall.

## Honest limits (MVP)

- No Windows service/Task Scheduler install yet: `muse-tg start`
  detaches the daemon so it survives terminal close, but nothing
  restarts it after a reboot or crash. The PC must stay awake with
  Rex running; muse-tg cannot wake it or start Rex.
- One pane, chosen locally. Switching panes is a local command, by
  design — Telegram cannot retarget typing.
- No passive mirroring/streaming: the bot speaks on `/capture`,
  approval previews, the single auto-reply card after an approved
  send, and real-loss restart reports (lost/corrupt watch, or
  owner messages dropped while down) — plus the pinned status
  card auto-edits itself while a watch runs (state changes, at most
  every 30s for ages, to expire the last-activity line about
  5 minutes after a watch finishes, and to retry failed
  status edits with backoff).
  Classification is screen heuristics (prompt = done, [y/n] =
  waiting, shell prompt at the tail = shell foreground, OpenCode
  idle model-line + footer tail = agent foreground -- neither
  line alone counts); ambiguous
  output times out / warns honestly instead of claiming completion
  or assuming an agent. Working-vs-quiet is a hash of the cleaned
  screen: a spinner/clock line that redraws with text counts as
  output changing (quiet may never fire), and output differing
  only in stripped spinner/format characters can read as quiet
  while streaming.
- Capture is a screen, not scrollback. The watch transcript
  stitches 5s polls, so output that scrolls a full screen between
  polls is still lost — it is labelled as a gap, and `/capture` on
  a full screen is labelled last-screen-only.
- Live-proven on the author's PC (Dec 2026): DPAPI login/doctor,
  pairing, `/status` + `/capture`, approved send with the
  prose-to-shell override, waiting-answer buttons, local
  pause/resume, second-daemon lock refusal, daemon stop/restart.
  Not exercised live in that run: unpair/logout (covered by the
  offline suite; exercising them live forces a re-pair/re-login).
  The test suite itself is fully offline (fake Telegram, fake
  bridge, fake clock), and one author-PC dogfood is not broad
  hardware/Windows-version coverage.
- The PC clock must be roughly correct: messages older than 5 minutes
  are ignored as stale, so a badly skewed clock makes the bot silent.
- `MUSE_TG_HOME` and proxy environment variables are trusted-local
  inputs; do not set them from untrusted sources.

Explicit non-goals: multi-pane/topics, passive mirroring, file
upload, non-Windows token storage, hosted relay, service install.

## Tests

```sh
python -m unittest -v
```

247 offline tests: pairing window/attempts/expiry, owner-only silence,
approve/deny/single-use/expiry/invalidation (pause, local unpair, pane
change), stranger-tap does not consume approval, refusals, capture
sanitizing/cooldown, kill/unpair, stale/replayed update rejection,
corrupt-state fail-closed, hash-only audit (incl. auto-reply
fail-closed), no-plaintext token store, token never in errors,
approval/result/status cards, auto-reply watch (5s poll, fast
Done on the OpenCode idle pair with send-race/busy/resume gates,
slow-capture scheduling), smarter summary,
waiting-answer buttons, stale status-button generation binding,
shell-foreground guard + override (incl. OpenCode idle-TUI
combined marker and its single-phrase negative controls),
watch persistence/restart
reconciliation, dropped-owner-message restart ping (stranger/empty
queue silence, peek failure, 100-update cap), status headline/working-vs-quiet/foreground
detail, capture
truncation labelling, transcript stitching, raw/full-output paging,
DPAPI blob exact-byte storage with read-back verification before
replace (a Windows text-mode write once corrupted blobs containing
a newline byte; login now proves the stored blob decrypts),
detached start/stop (lock refusal, child-exit log tail, local stop
generation), setup wizard (fresh run, idempotent skips, doctor /
no-session / bad-choice / step failure paths).

## License

MIT
