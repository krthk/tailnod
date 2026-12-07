# tailnod design

Status: v3.2, revised after review rounds 1–11 (Gemini 4 Neon); implemented and released (0.2.2). The client command is `nod`.

## Goal

Let a single tailnet admin approve root commands on any of their Linux machines
from one Telegram bot. Setting up a new machine on the tailnet should be one
command plus one tap in Telegram, with no secrets to copy by hand.

Starting point: [`jit-sudo`](https://github.com/krthk/jit-sudo). That runs one
bot per machine, with each machine polling Telegram. That design breaks as soon
as two machines share a bot: Telegram allows one `getUpdates` consumer per bot,
so button presses land on the wrong machine.

## Audience and threat model

There is one human. They own the tailnet (admin), own every enrolled machine and
are the only approver. The requesters are that human and the coding agents
(Claude Code, Codex) running under their Unix account.

**The adversary we design against is a misbehaving process running as the human's
Unix user on an enrolled host**, typically a coding agent. It can run anything
the user can, including talking to the hub directly. It cannot become root
except through tailnod.

| # | Threat | Defence |
| --- | --- | --- |
| T1 | An agent runs root commands the human did not intend | Every command needs a Telegram approval showing the exact command, the verified host, the user and the working directory. Approvals are single-use and short-lived. The root helper executes only the argv it sent, in its own process. |
| T2 | An agent abuses the hub API directly (forges results, squats slots, cancels real requests) | Hub API calls must come from the right node (`whois` StableID) **and** carry that host's bearer token. The token is issued at enrollment and readable only by root. |
| T3 | An agent tricks the root helper into accepting a fake approval (proxy variables, Python env injection, spoofed DNS or route) | The helper runs as `python3 -I` with a fresh environment and no proxy handler. It talks only to the pinned hub Tailscale IP, after checking with the local tailscaled, before every call, that this IP belongs to the pinned hub StableID. |
| T4 | Approving the wrong thing by accident or through deception | Commands are rendered with `shlex.join`. Control, bidi and non-printable characters are made visible. Oversized requests are rejected rather than truncated. Warnings cover hidden inputs (see below). Messages update after a decision, so stale buttons do nothing. |
| T5 | Other tailnet devices (phones, shared-in nodes) | Every endpoint requires a peer in the hub's own tailnet (exact `<host>.<suffix>` match). Shared-in devices are refused. Requests need enrollment, which needs an explicit approval in Telegram. Only the configured Telegram user, in its private chat, can decide anything. |
| T6 | Internet or LAN attackers | The hub binds only its Tailscale IPv4 address, with the socket bound to the Tailscale interface (`SO_BINDTODEVICE`): the kernel refuses connections arriving on any other interface, even from a LAN host that routes the 100.x address through the hub's LAN address. No public endpoint. Telegram is reached outbound over TLS. |
| T7 | Bot token leakage | The token lives only on the hub, is set from stdin, and reaches the service as a systemd credential. It never appears in arguments, the environment, logs or clients. |
| T8 | A non-root process on the hub machine impersonates the hub while it is down (restart, crash, boot) and answers "approved" | Clients pin the hub's node, not its process, so the hub listens on a privileged port (default 743) that only root or a process with `CAP_NET_BIND_SERVICE` can bind. The service gets exactly that capability. The client installer is downloaded as root with `curl -q --noproxy '*'`, so user proxy settings and `~/.curlrc` cannot redirect it either. |

**Residual risks, stated plainly.** These are mitigated by warnings, not prevented:

- **Data channels outside argv.** Commands that read user-writable files
  (`patch`, `dpkg -i ./x.deb`, `bash ./x.sh`) can have that input changed by the
  agent after approval. The message warns *"user-writable file arguments …"*.
  stdin is closed off by default: it is `/dev/null` unless the requester passes
  `--stdin` (a pipe or file) or `--tty` (a terminal), and either way the
  message warns that the command reads input the approver can't see. The hub
  adds the terminal warning itself for every `tty` request, so a client cannot
  omit it. Until 0.2 a terminal was passed silently, which an agent could
  exploit by allocating its own pseudo-terminal. When input really is piped
  but `--stdin` wasn't given, the client says it was dropped, so
  `… | nod tee FILE` can't silently truncate FILE; when a command fails with
  stdin withheld on a terminal, the client suggests `-y` or `--tty`.
- **Interactive programs.** With `--tty`, an interactive program run on a
  terminal the agent controls can be driven by keystrokes. Pagers are
  disabled. Approve `--tty` requests only if you are at the terminal yourself.

**Accepted risks** (single-admin tailnet):

- **Root on the hub machine, or the hub's service user.** It can approve pending
  requests on any host, but it cannot inject commands.
- **A compromised Telegram account.** It can approve pending requests, but it
  cannot create them. Use Telegram two-step verification.
- **Compromise of the Tailscale or Telegram services, and root on a client host.**
- **Hub outage.** There are no approvals while the hub is down. Normal `sudo`
  with a password keeps working everywhere.
- **Sudoers scope.** The only NOPASSWD target is a run-only file. Enrolling,
  upgrading and uninstalling all need real `sudo`.
- **Subnet routers with SNAT.** LAN traffic routed through an enrolled subnet
  router appears in `whois` as that router. The per-host token covers this, but
  don't enroll SNAT subnet routers without thinking about it.

Non-goals: multiple approvers, multi-tenant tailnets, macOS and Windows clients,
command allowlists or policy languages, replacing `sudo`.

## Architecture

```
 client host                          hub (always-on node)              Telegram
 ┌───────────────────────┐ tailnet WG ┌───────────────────────────┐ HTTPS ┌────────┐
 │ nod CMD...            │            │ tailnod-hub (user         │──────►│ bot    │
 │  └ sudo -n …/run ─────┼───────────►│  tailnod, sandboxed)      │◄──────│ (you)  │
 │    (root, python3 -I, │ ◄──────────│  HTTP on 100.x:743        │getUpd.└────────┘
 │     waits, runs cmd)  │ long-poll  │  whois + bearer token     │
 └───────────────────────┘            │  SQLite (WAL)             │
                                      └───────────────────────────┘
```

- **Hub: `tailnod-hub`.** One Python process using only the standard library.
  - Runs as the static system user `tailnod` under systemd sandboxing.
  - Has one HTTP listener on the machine's Tailscale IPv4 address, found at
    startup with a retry loop until tailscaled is up. Clients only ever connect
    to the pinned IPv4 address, so no IPv6 listener is needed.
  - The listener is bound to the interface holding that address (found with
    `SIOCGIFCONF`, since the unit allows no `AF_NETLINK`; exactly one interface
    must hold it, so userspace networking fails at startup). `SO_BINDTODEVICE`
    needs no capability on Linux 5.7+. Local connections on the hub machine
    still match, because their route's interface is the one that owns the
    address. The binding is by interface index, and tailscaled recreates its
    TUN device when it restarts, so a watchdog thread checks every 10 s that
    the index and address are unchanged. If not, the hub logs
    `bind_device_changed` and exits 1, and systemd (`Restart=always`) starts it
    again on the new interface.
  - Runs the only Telegram poller for the bot, plus a sweeper thread.
  - Bounded handler threads (32), 10 s socket timeouts, no keep-alive
    (`Connection: close`) and a 64 KiB body cap.
  - Peers are checked before any request body is read.
  - Identifies peers with the `tailscale whois --json -- <ip>` CLI (a stable
    interface, and one process per call is fine at this volume). The peer IP is
    validated with `ipaddress` first.
- **Client.** A single self-contained, **run-only** file,
  `/usr/local/libexec/tailnod/run` (`#!/usr/bin/python3 -I`, `root:root 0755`).
  - It has no admin subcommands.
  - It is the only `NOPASSWD` sudoers target:
    `USER ALL=(root) NOPASSWD: /usr/local/libexec/tailnod/run`. There is one
    rule and no `Defaults` lines, so it works with both classic sudo and
    sudo-rs.
  - `/usr/local/bin/nod` is a two-line wrapper that execs
    `sudo -n /usr/local/libexec/tailnod/run "$@"`.
- **Installer.** `install.sh`, a bash script served by the hub. It installs,
  enrolls (`--enroll`), upgrades and uninstalls (`--uninstall`). It always
  needs real `sudo`. It embeds the hub's IPv4 address, its StableID and the
  SHA-256 of the client file it downloads.

## Identity, enrollment and host tokens

- **Peer identity.** Every hub API call runs `whois` on the peer address (with
  any `::ffff:` prefix stripped). Peers outside the hub's tailnet, meaning a
  node name other than exactly `<label>.<suffix>`, get 403.
  - The hostname shown in Telegram is the Tailscale node name.
  - Tagged nodes, whose owner is reported as `tagged-devices`, are shown by
    their tags.
- **Enrollment.** The root installer generates a 128-bit `enroll_id` and sends
  `POST /v1/enroll {enroll_id}`.
  - The hub refuses with **409** if the StableID is already enrolled. To
    re-enroll, revoke the host first.
  - It allows **one pending enrollment per StableID**. Enrollments expire after
    10 min, and a rejection starts a 60 s cooldown. The hub records the request against the peer's
  StableID and sends:
  > 🆕 Enroll host **devbox** (owner alice@…, Linux)? [Enroll] [Reject]

  The callback data is `e:<enroll_id>` or `x:<enroll_id>` (34 bytes). The installer then long-polls `GET /v1/enroll/<enroll_id>`.
  - On approval, the hub generates a 256-bit host token and returns it once, to
    the same StableID, on that poll. It clears the stored plaintext atomically
    in the same transaction. The sweeper also clears tokens that nobody
    collected within 10 min.
  - The hub stores only `sha256(token)`.
  - The client writes the token to `/etc/tailnod/token` (`root:root 0600`).
  - An unprivileged process can't steal the token mid-enrollment. It doesn't
    know the `enroll_id`, and the token is returned once only.
- **Authentication on every `/v1/requests*` call.** The hub requires
  `whois(peer).StableID == host.stable_id` **and**
  `sha256(bearer) == host.token_hash`.
- **Re-enrollment.** Re-running the installer on an enrolled host only refreshes
  the client, after checking `GET /v1/ping` with its token. Deleting and
  re-adding the node in Tailscale changes its StableID, so the host has to
  enroll again.
- **Revocation.** `tailnod-hub revoke HOST` deletes the host and its token.
  Removing the node from the tailnet also cuts it off.
- **Pinning the hub.** `/etc/tailnod/client.json` stores the hub's IPv4
  address, port and StableID. The hub embeds these values in `install.sh`, and
  the installer checks them with `tailscale whois` before writing the file. Before **every** call to the hub, the client runs local
  `tailscale whois <hub-ip>` and sends nothing unless the result is the pinned
  StableID. If Tailscale went away mid-wait, the pinned 100.x address could
  route elsewhere, and the host token must not follow it. A failed check
  before the request is created exits 69; during the wait the client retries
  (tailscaled may be restarting) and exits 69 once the request has expired;
  before `/started` it exits 69 and nothing runs.

## Request lifecycle

1. `nod [--reason R] [--ttl 10m] [--stdin | --tty] [--] CMD ARGS...`. Option parsing stops at
   the first non-option argument, and at most one leading `--` is removed.
2. The root client:
   - Sets `umask 022` and builds a fresh environment:
     - Secure `PATH` and `LANG=C.UTF-8`.
     - `TERM` if it matches `^[A-Za-z0-9_.+-]{1,64}$`.
     - `PAGER=cat`, `SYSTEMD_PAGER=` and `GIT_PAGER=cat`.
     - `HOME=/root` and `USER`/`LOGNAME=root`.
     - Nothing else is kept.
   - Resolves `CMD` to an absolute path:
     - bare names are looked up on the secure path, and the client exits 127
       locally, without contacting the hub, if a name isn't found;
     - relative paths containing `/` are resolved against the current directory.
   - Computes `real_path = realpath(abs_path)`. Both values are sent, and the
     message shows `abs_path → real_path` when they differ.
   - Computes warnings (below).
   - Generates a 128-bit request ID and sends
     `POST /v1/requests {id, user, cwd, argv, real_path, reason, ttl, warnings, stdin}`.
     `stdin` is `none` (replaced by `/dev/null`, the default), `piped` (`--stdin`,
     refused on a terminal) or `tty` (`--tty`, refused without one).
     `argv[0]` is `abs_path`.
     `user` comes from `SUDO_USER`.
3. The hub authenticates the call, checks the pending limit (atomically with the
   insert) and the TTL ceiling (1 h), and renders the message. The limit is 3 per host, counting requests
   that are `pending` or `approved`.
   - If the message would be longer than 3500 characters, it returns 400.
   - Otherwise it inserts the row and **sends the Telegram message before
     replying 201**.
   - If Telegram fails, it marks the row `failed` and returns 502, and the
     client tells the user to fall back to `sudo`.
4. The client long-polls `GET /v1/requests/<id>?wait=25` with a 35 s socket
   timeout. Connection errors are retried with backoff until the TTL runs out.
   - `SIGINT`, `SIGTERM` and `SIGHUP` trigger `POST …/cancel` with a 5 s timeout
     before exiting.
   - Cancel is allowed while the request is `pending` or `approved`.
5. A button press. Callback data is `a:<id>` (approve) or `r:<id>` (reject) for
   requests, and `e:<id>` or `x:<id>` for enrollments.
   1. The hub checks the callback: `from.id` is the approver, the message exists,
      and the chat is the configured private chat.
   2. It records the decision with a compare-and-set (`WHERE status='pending'`).
   3. It answers the callback immediately.
   4. It re-renders the message from the database row.

   A second tap is answered with *"Already approved/rejected"*.
6. On `approved`, the client sends `POST …/started`.
   - This moves `approved → running`. It is idempotent only while the status is
     already `running`, and it never revives a terminal state.
   - It is allowed until `max(expires_at, approved_at + 60s)`.

   The client then runs
   `subprocess.run(argv, executable=real_path, env=clean_env, close_fds=True, restore_signals=True)`
   in the inherited working directory, which it never changes. stdout and stderr
   are inherited, and stdin follows the `stdin` mode.
   - Signals: `SIGTERM` and `SIGHUP` are always forwarded to the child.
   - `SIGINT` is forwarded only when there's no terminal (agents). With a
     terminal, Ctrl-C already reaches the child through the foreground process
     group.
   - If the program can't be executed, the result is reported as exit 126 or 127. When it finishes, the client sends
   `POST …/result {exit_code}`.
7. Telegram edits are serialised per request and always rendered from the
   current database row, so a fast result can't be overwritten by a slower
   "approved" edit. If an edit fails because the message is more than 48 h old,
   the hub replies to the original message instead.
8. The sweeper runs every 30 s:
   - `pending` past `expires_at` → `expired`;
   - `approved` past the start grace period → `expired`;
   - `running` with no result after 24 h → `abandoned`.

   The message is updated in each case.

The hub returns statuses, never commands. Approval is bound to the command
because the client process that generated the ID also holds the argv.
`executable=real_path` means that a symlink retargeted after approval has no
effect.

### Warnings in the message (informational, never blocking)

- **Interpreter or wrapper.** The executable's basename is a shell or
  interpreter (`sh`, `bash`, `dash`, `zsh`, `fish`, `python*`, `perl`, `ruby`,
  `node`, `env`, `xargs`, `find`, `sudo`, `su`, `busybox`, `awk`, `make`).
- **Executable not root-controlled.** The resolved executable, or any of its
  parent directories, is not root-owned, or is writable by group or others.
- **User-writable arguments.** Any argument that names an existing path where
  the path or its parent directory has `st_uid != 0` or `st_mode & 0o022`. This
  is a plain `stat`; the client never switches UID.
- **Piped stdin.** Only when `--stdin` passes non-terminal input: "the command reads piped stdin; its
  content is not shown".
- **Attached terminal.** Added by the hub for every `--tty` request: "a terminal
  is attached (--tty): whoever controls it can type input you cannot see;
  approve only if you are at that terminal".

## Hub storage

- **Location.** The state directory (default `/var/lib/tailnod-hub`) can be any
  existing directory, for example a dedicated dataset on a data pool. It is owned
  by `tailnod:tailnod` with mode `0700`. The unit refuses to start unless the
  directory exists and belongs to the service user, so an unmounted filesystem
  fails closed instead of silently starting with an empty database.
- **Database.** SQLite in WAL mode with `busy_timeout=5000`. Tables:
  - `hosts` (stable_id, name, owner, tags, token_hash, enrolled_at);
  - `enrollments` (enroll_id, stable_id, status, msg_id, token_once,
    expires_at);
  - `requests`, with lifecycle timestamps on the row;
  - `kv`, which holds the Telegram update offset.
- **Audit.** Every state transition goes to the journal as one structured line.
  The `requests` table is the durable record. There is no automatic pruning; the
  volume is tiny. `tailnod-hub prune --days N` exists for manual use.
- **Admin CLI.**
  - `tailnod-hub hosts|revoke|pending|prune` touch the database. Run as root,
    they re-execute themselves as `tailnod` via `runuser`, so database files
    are never root-owned.
  - `set-token`, `set-approver` and `test` run as root.
  - Files:
    - `/etc/tailnod-hub/` is `root:tailnod 0750`;
    - `config.json` (approver ID, chat ID) is `root:tailnod 0640`;
    - `bot.token` is `root:root 0600` and reaches the service only through
      `LoadCredential=`.

## Telegram

- **Bot.** One bot per tailnet; the token exists only on the hub.
- **Recipients.** The approver is one user ID and the chat is that user's private
  chat with the bot (`chat.type == "private"`; there is no separate chat-ID
  setting). Anything else is ignored, except that a callback from the
  wrong user gets "Not authorized".
- **Polling.** `getUpdates` with
  `allowed_updates=["callback_query","message"]` and `timeout=25`. The offset is
  stored after each batch.
  - Errors back off exponentially up to 60 s.
  - On 429, the poller waits for `retry_after`.
  - A 409 is logged at error level: another consumer is using the token.
- **Client hardening.** The Telegram client catches every network, HTTP, JSON
  and `http.client` exception, serialises booleans as `true`/`false`, and never
  includes the URL (which contains the token) in errors.
- **Chat commands.** `/pending` and `/hosts` send plain-text lists, with no
  buttons.

## Setup

**Hub (once, on an always-on tailnet node).**
1. Optionally, create a dedicated directory or dataset for state and pass it as
   `--state-dir`.
2. Run `sudo ./install-hub.sh [--state-dir DIR]`. It creates the `tailnod` user, installs
   `/usr/local/lib/tailnod-hub` and the unit, and gives the state directory to
   `tailnod` (recursively, so a restored directory works after a rebuild). It
   enables the service once the token and approver are set. For state on a
   late-mounted filesystem, add `AssertPathIsMountPoint=` in a drop-in.
3. Run `sudo tailnod-hub set-token` and paste the token on stdin.
4. Run `sudo tailnod-hub set-approver <telegram-user-id>`.
5. Send `/start` to the bot, then run `sudo tailnod-hub test`.
6. Tailnet policy: allow your devices to reach the hub on TCP 743 (for example
   `tag:<hub-tag>:743`).

**Client (each machine).**
```
sudo bash -c 'set -o pipefail; ip=$(tailscale ip -4 <hub-name>) && curl -q --noproxy "*" -fsSL "http://$ip:743/install.sh" | bash'
```
The hub is resolved through tailscaled, never through LAN DNS. The command fails
closed if Tailscale is down or the hub isn't in the tailnet.
The installer:
- Is wrapped in `main(){…}; main "$@"` so a partial download does nothing, and
  reads nothing from stdin.
- Refuses to run unless `SUDO_USER` is set; `--user` overrides this.
- Checks that `tailscale status` works and that `tailscale whois <hub-ip>`
  matches the hub StableID embedded in the script. That StableID is rendered by
  the hub from its own `whois`.
- Downloads `run` with proxies disabled (`--noproxy '*'`) and verifies its
  embedded SHA-256.
- Installs the client and the wrapper.
- Writes `/etc/sudoers.d/tailnod` (`0440`, checked with `visudo -cf`) and
  `/etc/tailnod/client.json`.
- Enrolls, unless the host token already works (`GET /v1/ping`). **Tap Enroll in
  Telegram.**

Afterwards, with `$hub` set as in the install command:
- Ending the command with `| bash -s -- --enroll'` retries an enrollment that timed out.
- Ending it with `| bash -s -- --uninstall'` removes the client.
- Re-running the installer upgrades the client.

## Hub HTTP API (tailnet only, JSON)

All endpoints require a peer whose `whois` result is in the hub's tailnet.

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /install.sh`, `GET /run` | tailnet peer | Installer and client |
| `POST /v1/enroll` | tailnet peer, not enrolled | `{enroll_id}` → 202. 409 if already enrolled or one is pending; 429 during the cooldown |
| `GET /v1/enroll/<enroll_id>?wait=25` | same StableID | Status; the token is returned once on approval |
| `GET /v1/ping` | host token | Health and token check; returns `latest_client` and `min_client` |
| `POST /v1/requests` | host token | Create a request; 201 includes `latest_client`. 426 (with `min_client`) if the client is below `MIN_CLIENT_VERSION` |
| `GET /v1/requests/<id>?wait=25` | host token, owner | Status (long-poll) |
| `POST /v1/requests/<id>/cancel` | host token, owner | Cancel while `pending` or `approved` |
| `POST /v1/requests/<id>/started` | host token, owner | `approved → running` (idempotent) |
| `POST /v1/requests/<id>/result` | host token, owner | Exit code |

Request IDs are 128-bit random values created by the client. A duplicate gets
409, and any other host gets 404.

**Client versions (0.2.1).** Every client call carries `X-Tailnod-Client:
X.Y.Z`, and the installer sends it on its post-install ping. On authenticated
calls the hub stores it per host (strict ASCII `X.Y.Z`; a missing or malformed
header never overwrites a known value; at most one write per 5 minutes unless
it changed). It is informational and adds no trust in either direction: only
root on a client can send it, and only about its own host.
- **Floor.** `MIN_CLIENT_VERSION` (normally `None`) is checked against the live
  header on `POST /v1/requests` only. A missing header counts as below it.
  Status, `/started`, `/result`, `/cancel`, `/v1/ping`, enrollment and the
  installer are never blocked, so in-flight requests finish and the upgrade
  path always works. The client maps 426 to exit 78.
- **Notices.** The client prints a one-line note when the hub's
  `latest_client` (validated as `X.Y.Z`) is newer. `latest_client` is the
  `VERSION` line of the client file the hub serves, not the hub's own version,
  so a hub-only release does not nag. It never prints an install
  command: agents relay `nod`'s output, and the admin should not learn to paste
  root commands an agent handed them. The hub sends a Telegram list of outdated
  hosts once the set gains a host, but not until 24 h after the hub itself was
  upgraded, then at most weekly; upgrading hosts one by one sends nothing.
- **No self-update.** Installing code as root on a client stays a human
  action. A hub that could push updates would turn hub compromise into root on
  every client. Signed, one-tap fleet updates (key off the hub) are a possible
  later phase.

## Relationship to agent-jit and jit-sudo

- **agent-jit** grants a time-boxed blanket sudo window. It is independent and
  coexists with tailnod, which approves single commands.
- **jit-sudo** is superseded. Reused pieces: the Telegram message layout,
  random request IDs and the approve/reject state machine.

## Review history

The design and code were reviewed with Gemini 4 Neon (XHigh), using the
Antigravity CLI in read-only mode.

| Round | Scope | Outcome |
| --- | --- | --- |
| 1 | Design v1 | Added: per-host tokens, hub pinning, proxy and environment isolation, input warnings, display hardening, static service user. Cut: allowlist, `IP_FREEBIND`, events table, tarball. Pushed back on LocalAPI and response signing (both accepted in round 2). |
| 2 | Design v2 | Fixed: admin subcommands reachable through the NOPASSWD rule (client made run-only), re-enrollment token takeover, installer DNS trust, symlink swap. Verdict: implement. |
| 3 | Implementation | Fixed: negative `Content-Length`, keep-alive slot exhaustion, non-atomic caps, dangling-symlink warning bypass, private-chat check, installer trap and token handling, client error paths, revoke/sweep interaction. Added: stdin closed off by default. |
| 4 | Fixes | Fixed: transaction lock leak on a failed `BEGIN`. Added: notice when piped stdin is dropped. |
| 5 | Final diff | Ship. |
| 6 | Deployment and whole session | Fixed: hub impersonation through an unprivileged port (moved to 743), user proxy or `~/.curlrc` redirecting the installer download, slow-request slot exhaustion (total read deadline, per-peer cap, authentication before reading bodies), "approved; running" printed before the hub confirmed the start, a signal race at the start, exit codes for revocation and bad local config, warnings for paths created after approval, wrappers missing from the shell list. |
| 7 | Fixes for round 6 | Confirmed all targeted findings fixed. Fixed: empty-body POSTs rejected, warnings on non-path arguments containing `/`, a traceback when the read deadline closed a connection, the install one-liner exiting 0 on failure, HEAD bodies, `nod ""` skipping sudo. |
| 8 | README security section | Fixed: the client verified the hub once per run, not before every call (a mid-wait route change could carry the host token elsewhere). README corrected: token-free endpoints, port 743 bindable with `CAP_NET_BIND_SERVICE`, hub compromise controls later installs and upgrades, pseudo-terminal input, Telegram visibility, enrollment prompts, the TLS trade-off. |
| 9 | Interface binding (design collaboration) | Designed with the reviewer: `SO_BINDTODEVICE` on the Tailscale interface, found by `SIOCGIFCONF` because `if_nameindex()` needs `AF_NETLINK`, which the unit forbids (confirmed under the unit's restriction); interface index recorded before binding; watchdog with restart on a recreated interface. Tested locally: wrong-interface connections are refused before reaching the server; local connections to the Tailscale address still arrive (the reviewer expected otherwise). Also: `/started` retries for ~15 s to ride out a hub restart, retry state reset per attempt, no sleep after the last attempt, a one-time note while Tailscale is unverifiable. Implementation review: ship; it confirmed the local-delivery reasoning (`rt_iif` of the local route) and the struct layouts. Folded in: no stale-binding report after an intentional stop, Ctrl-C stays responsive during `/started` retries, a clear error on kernels older than 5.7, more tests. |
| 10 | Hardening suggestions | Adopted: a terminal reaches the command only with `--tty`, and the hub adds the terminal warning itself (closes the silent pseudo-terminal bypass). Deferred to a later release: TLS with a hub key pinned on clients and in the install command; the TLS handshake must run in handler threads under the read deadline, not in the accept loop. |
| 11 | Client updates (design critique before building) | Phase 1 only: versions reported and shown, Telegram list of outdated hosts, a minimum-version floor. Adopted from the critique: no install command in `nod`'s output (agents relay it), a notice on every run instead of a once-a-day state file, the installer reports its version, nudges only when the outdated set grows and after a 24 h grace, strict ASCII version parsing, newer clients accepted, a test keeping the floor at or below the release, throttled writes. |
