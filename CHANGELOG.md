# Changelog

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
