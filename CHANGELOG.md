# Changelog

## 0.2.2 (2026-12-06), hub only

- The hub registers its chat commands (`/pending`, `/hosts`) with Telegram at
  startup, scoped to the approver's private chat, so they appear in the
  bot's command menu. Retried until Telegram is reachable.
- "Latest client" is now the version of the client file the hub serves, not
  the hub's own version. The client stays at 0.2.1: no client upgrade, and no
  update notices, for this release.

## 0.2.1 (2026-12-06)

- Clients report their version (`X-Tailnod-Client`), including right after an
  install or upgrade. The hub shows it per host in `/hosts` and
  `tailnod-hub hosts`.
- `nod` notes when a newer client is on the hub. It does not print an install
  command.
- Telegram lists hosts on an older client 24 h after a hub upgrade, then at
  most weekly.
- `MIN_CLIENT_VERSION` (unset in this release) lets a future security release
  refuse new requests from older clients with exit 78 until they are
  upgraded. Clients are never updated automatically.

## 0.2.0 (2026-12-06)

**Behaviour change:** a terminal is no longer passed to the command
silently. stdin is `/dev/null` unless you pass `--stdin` (pipe or file) or the
new `--tty` (terminal). A coding agent could otherwise allocate its own
pseudo-terminal and feed input the approver never sees.

- `nod --tty`: pass the terminal for prompts, editors and interactive shells.
  The hub adds a warning to every such request itself, so older clients get
  it too. `--tty` without a terminal, or `--stdin` on one, is refused (64).
- When a command fails with stdin withheld on a terminal, `nod` suggests `-y`
  or `--tty`.
- Hub: a Telegram message that never left (DNS, connect or TLS failure) is
  retried once, so a brief network blip no longer fails a request with 69.
  Network errors from Telegram are logged with their cause (token redacted).
- Hub to Telegram send timeout 8 s per attempt; the client waits up to 30 s
  for the hub to create a request, and the installer 30 s to request
  enrollment.

## 0.1.2 (2026-12-06)

- The hub's listener is bound to the Tailscale interface (`SO_BINDTODEVICE`):
  the kernel refuses connections arriving on any other interface, such as a
  LAN host routing the hub's Tailscale address through its LAN address. A
  watchdog restarts the hub (through systemd) if tailscaled recreates its
  interface. The hub now needs Linux 5.7+ and Tailscale's kernel interface
  (not userspace networking).
- Client: `/started` retries for about 15 s so an approval survives a hub
  restart; a one-time note when Tailscale cannot confirm the hub while
  waiting.

## 0.1.1 (2026-12-06)

- The client now confirms the hub's Tailscale identity before every call to
  the hub, not once per run. If the check fails, nothing is sent (so the host
  token never follows a stale route): `nod` exits 69, and nothing runs.
- README: the security model was corrected and extended after review (which
  endpoints need a token, port 743 and `CAP_NET_BIND_SERVICE`, installs and
  upgrades as trust-on-first-use, pseudo-terminal input, Telegram visibility,
  enrollment prompts, the TLS trade-off).

## 0.1.0 (2026-12-06)

First public release.

- Hub (`tailnod-hub`): a Telegram bot that approves one root command at a time
  for enrolled tailnet machines. Python standard library only; SQLite state;
  a sandboxed systemd unit on privileged port 743.
- Client (`nod`): a run-only helper behind a single NOPASSWD sudoers rule. It
  pins the hub by Tailscale IP and StableID, runs the approved command once
  with a clean root environment and no shell, and uses sysexits-style codes for
  its own outcomes.
- `nod --version` and `tailnod-hub --version`.
