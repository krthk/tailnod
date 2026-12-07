# Changelog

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
