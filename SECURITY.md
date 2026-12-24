# Security policy

muse-tg types into a terminal on behalf of a paired Telegram
account. Treat security reports accordingly: a bug here can be a
keyboard into someone's PC.

## Reporting

Please report vulnerabilities privately via GitHub Security
Advisories ("Report a vulnerability" on the Security tab), not in
public issues. Include a repro with fake/mock panes only — never
paste a real bot token, pairing code, pane capture, state file, or
audit log into a report.

## If your bot token may have leaked

1. Revoke it in @BotFather immediately (`/revoke`). That is the real
   kill switch for the bot itself.
2. Stop the daemon and run `muse-tg logout` locally to delete the
   stored token, and `muse-tg unpair` to revoke the paired account.
3. Create a fresh bot/token, `muse-tg login` with the hidden prompt,
   and re-pair locally.

## If your Telegram account may be compromised

`pause` is not a lockout — the paired phone can `/resume` it. Run
`muse-tg unpair` locally (or stop the daemon / revoke the token in
@BotFather), secure the Telegram account, and enable two-step
verification before re-pairing.

## Scope notes

Telegram bot chats are not end-to-end encrypted; pane captures are
visible to Telegram. Same-Windows-user malware can decrypt the DPAPI
token blob and rewrite state — muse-tg does not defend against a
compromised PC account. See the README security model and honest
limits for the full residual list.
