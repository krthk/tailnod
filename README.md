# tailnod

Approve root commands on any of your Linux machines from **one Telegram bot**,
with your **Tailscale tailnet** as the source of host identity. It's built for a
single person who administers their own tailnet and wants coding agents (or
themselves) to run `sudo` commands only after a tap on their phone.

```
$ nod --reason "restart after config change" systemctl restart nginx.service
nod: waiting for approval in Telegram (expires 14:05)
```

Telegram then shows:

> 🔐 **sudo** on **devbox** as **alice**
> `/usr/bin/systemctl restart nginx.service`
> 📁 `/home/alice/src/site` · 💬 restart after config change
> [✅ Approve] [⛔ Reject]

Successor to [jit-sudo](https://github.com/krthk/jit-sudo), which needed one bot
per machine. The design, threat model and review history are in
[docs/design.md](docs/design.md).

## How it works

- **The hub** (`tailnod-hub`) runs on one always-on machine. It is the only
  process that holds the bot token and polls Telegram. It listens only on its
  Tailscale IPv4 address and identifies every caller with `tailscale whois`.
- **Each client machine** gets a single run-only helper, which is its only
  passwordless sudo rule. The helper sends the exact, resolved command to the
  hub, waits for your decision, and then runs *that* command itself.
- **Hosts enroll with one tap.** The installer asks the hub, you approve in
  Telegram, and the host receives a token that only root can read. You never
  copy a secret by hand.

## Install the hub (once)

On an always-on Linux machine in your tailnet, with Python 3.9+, kernel 5.7 or
later, and Tailscale using its normal kernel interface (not userspace
networking):

```bash
git clone https://github.com/krthk/tailnod && cd tailnod
sudo ./install-hub.sh [--state-dir /path/to/existing/dir]
sudo tailnod-hub set-token                    # paste the BotFather token; input is hidden
sudo tailnod-hub set-approver <your-telegram-user-id>
# send /start to your bot from that Telegram account, then:
sudo tailnod-hub test
sudo systemctl enable --now tailnod-hub
```

The hub listens on TCP 743 on its Tailscale address, bound to the Tailscale
interface. The port is deliberately below 1024: no non-root process on the hub
machine can take it over while the hub is restarting and pretend to be the hub.
The unit grants the service only `CAP_NET_BIND_SERVICE` for this. In your
tailnet policy, allow your own devices to reach it, for example
`{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:yourhub:743"]}`,
or the equivalent grant.

If the hub's state lives on a filesystem that is mounted late (a ZFS dataset,
say), add a drop-in so the unit also requires that mount:
`AssertPathIsMountPoint=/path/to/state` under `[Unit]`, plus `Requires=` and
`After=` on the unit that mounts it. The unit already
refuses to start unless the state directory exists and belongs to `tailnod`.

## Add a machine

```bash
sudo bash -c 'set -o pipefail; ip=$(tailscale ip -4 <hub-name>) && curl -q --noproxy "*" -fsSL "http://$ip:743/install.sh" | bash'
```

Then tap **Enroll** in Telegram. The hub address is resolved through
tailscaled, not through LAN DNS, and the installer verifies the hub's Tailscale
identity before it installs anything. The download runs as root, so no user
proxy setting or `~/.curlrc` can swap the script on its way in.

- Retry enrollment: end the command with `| bash -s -- --enroll'`.
- Upgrade: run the same install command again. After upgrading the hub, upgrade
  each client, including the hub machine's own.

**Keeping clients current.** Clients never update themselves: an update runs as
root, and a hub that could push one would control every machine. Instead:
- `nod` prints a one-line note while a newer client is on the hub, and the
  hub's `/hosts` lists each host's client version (installs report theirs
  immediately).
- 24 hours after a hub upgrade, Telegram lists any host still on an older
  client, then reminds you at most weekly.
- A release that fixes a client-side security problem can set a minimum client
  version. Older clients then cannot create requests (exit 78, "rerun the
  installer") until you upgrade them. Requests already in flight, upgrades and
  enrollment keep working.
- Uninstall: end the command with `| bash -s -- --uninstall'`, then
  `sudo tailnod-hub revoke <host>` on the hub.

Works with classic sudo and with sudo-rs (the installer writes one plain
`NOPASSWD` rule).

## Use

```bash
nod [--reason TEXT] [--ttl 10m] [--stdin | --tty] [--] COMMAND [ARGS...]
```

- Requests expire after 10 minutes by default (`--ttl`, at most 1 h). Each
  approval runs the command once.
- The command runs with a clean root environment in your current directory.
  Pagers are disabled.
- The command's stdin is `/dev/null` unless you ask: `--stdin` passes piped
  or redirected input, `--tty` passes your terminal (for prompts, editors and
  interactive shells). Either way the approver is told that the command reads
  input they can't see. Without `--tty`, `nod apt upgrade` can't ask
  "Continue?": use `-y`, or `--tty` if you are at the terminal.
- There is no shell: pipes, redirects and globs are not interpreted. Write
  files with `… | nod --stdin tee FILE`.
- Ctrl-C (or SIGTERM) while waiting cancels the request.
- Once nod prints `nod: approved; running`, its exit status is the command's
  own. Before that, nod uses its own codes so scripts and agents can tell what
  happened: `64` bad usage, `69` hub unavailable, `75` no decision in time or
  too many open requests, `77` rejected (don't retry), `78` host not enrolled
  or revoked, or bad local config, `127` command not found (nothing was sent),
  `130` cancelled.

`nod --help` and `nod --version` work without sudo. The help has the full
reference, including guidance for coding agents: give a specific `--reason`,
allow a tool timeout longer than the TTL, and never resubmit a rejected command.

The approval message warns you about:
- shells, interpreters and wrappers, where the arguments don't show what will
  run;
- programs or file arguments that you, the user, could change after approval;
- piped stdin (`--stdin`) or an attached terminal (`--tty`).

Hub administration:

```bash
sudo tailnod-hub hosts            # enrolled hosts and their client versions
sudo tailnod-hub revoke HOST      # cut a host off
sudo tailnod-hub pending          # open requests
sudo tailnod-hub prune --days 180
```

In Telegram, `/pending` and `/hosts` give the same lists.

## Security model

The full threat model is in [docs/design.md](docs/design.md); this is the
summary.

### Who it defends against

A misbehaving process running as *your* Unix user on an enrolled machine,
typically a coding agent. It can do anything you can, including talking to the
hub directly. It must not be able to become root except through a command you
approved.

| Threat | Defence |
| --- | --- |
| An agent runs a root command you didn't intend | Every command needs a tap in Telegram. The message shows the exact command, the verified host, the user and the working directory. Each approval runs once and expires. |
| An agent points the root helper at a fake hub (proxy variables, Python environment injection, DNS) | The helper runs as `python3 -I`, ignores proxy settings and your `PATH`, and connects only to the pinned hub address. Before every call, the local Tailscale daemon must confirm that the address still belongs to the hub's node. |
| An agent uses the hub's command API itself: fakes a result, cancels or approves a request | Command calls must come from the enrolled node **and** carry that machine's token, which only root can read. (An agent can still hold connections open and briefly block `nod` on its own machine.) |
| A local process on the hub machine poses as the hub while it restarts | The hub listens on port 743. With default Linux settings, only root or a process holding `CAP_NET_BIND_SERVICE` can bind it. |
| An agent tricks you into approving something else (hidden characters, truncation, concealed input) | Control and bidi characters are shown visibly, and oversized requests are refused rather than cut off. Best-effort warnings flag common shells, interpreters and wrappers, programs and path arguments your user could change, and piped stdin. |
| Other tailnet devices, or LAN and internet attackers, try to submit or approve commands | The hub's listener is bound to the Tailscale interface, so the kernel refuses connections arriving any other way. It has no public endpoint and answers only nodes of its own tailnet, not nodes shared in from other tailnets. Command calls need an enrolled host, and enrolling needs a tap in Telegram. Only your Telegram user, in a private chat, can decide. |
| The bot token is exposed (process lists, logs, clients) | It lives only on the hub, in a root-only file the service reads through systemd's `LoadCredential=`. It never appears on clients, in command lines, in environment variables or in logs. |

**Warned about, not prevented:**
- **Files changed after you look.** A command that reads a file your non-root
  user can write (`dpkg -i ./x.deb`, `bash script.sh`) can have that file
  swapped between your reading the request and the command running.
- **Terminal input.** A terminal reaches the command only with `--tty`, and
  the message then says so. An agent can create its own pseudo-terminal, so a
  `--tty` request can carry input you can't see, or drive a shell or editor.
  Approve `--tty` only if you are at that terminal. (Before 0.2, a terminal
  was passed silently; the hub now adds the warning even for older clients.)
- **The warnings are heuristics.** Many tools that run other code (`docker`,
  `rsync -e`, `ssh -o ProxyCommand`, package managers) are not flagged.
  Approving `bash -c …`, an editor or such a tool is approving whatever it turns
  out to do.

**Be careful with:**
- **Enrollment prompts.** Tap **Enroll** only right after running the
  installer yourself. A non-root process on an unenrolled tailnet machine can
  ask to enroll it, and would receive that machine's token.
- **Secrets on the command line.** Telegram bot messages are not end-to-end
  encrypted. Telegram's servers, your chat history and the hub's log and
  database all see the full command, arguments, directory and reason.

**Not defended:**
- **Root or the `tailnod` service user on the hub machine.** Either can approve
  any pending or future command or enrollment. They also serve the installer
  and client, so they control what runs as root on any machine you install or
  upgrade afterwards. On an installed client, `nod` only ever runs the command
  it sent; the hub's replies never supply a command.
- **A stolen Telegram account.** It can approve any pending or future command
  or enrollment, but cannot create requests. Turn on two-step verification.
- **Compromise of Tailscale or Telegram themselves, or root on a client.**
- **Outages of the hub, Tailscale or Telegram.** There are no approvals then,
  but normal `sudo` with your password keeps working.

### How the client–hub connection is secured

Plain HTTP inside Tailscale's WireGuard tunnel, with checks in both directions.

1. **Transport.** WireGuard encrypts and authenticates traffic between the two
   nodes, so it cannot be read or silently changed in transit. The hub listens
   only on its Tailscale address, and its socket is bound to the Tailscale
   interface (`SO_BINDTODEVICE`, which needs no extra privilege). The kernel
   therefore refuses connections arriving on any other interface, such as a
   LAN host routing the hub's Tailscale address through its LAN address,
   before they reach the hub. Processes on the hub machine itself can still
   connect. If Tailscale recreates its interface (when tailscaled restarts),
   the hub notices within 10 seconds and exits, and systemd restarts it on the
   new interface.
2. **The hub checks the caller.** For every HTTP request, the hub asks its own
   Tailscale daemon which node the connection came from (`tailscale whois`)
   and refuses nodes outside its tailnet. Command calls (`/v1/requests…`,
   `/v1/ping`) also need the enrolled node's StableID (Tailscale's ID for a
   node, which survives IP and name changes) and that machine's token: 256
   random bits issued at enrollment, stored root-only in `/etc/tailnod/token`.
   Once the installer collects the token, the hub keeps only its SHA-256 hash;
   an uncollected token is cleared after 10 minutes. The token is what stops a
   non-root process on an enrolled machine, whose traffic does come from the
   right node. The installer, client download and enrollment endpoints need
   only tailnet membership.
3. **The client checks the hub.** `/etc/tailnod/client.json` pins the hub's IP,
   port and StableID. Before every call to the hub, the root helper asks the
   local Tailscale daemon whether that IP still belongs to that StableID. If
   not, it sends nothing: at the start it exits 69; while waiting it retries
   (Tailscale may be restarting) and exits 69 when the request expires. With
   the default port, whatever answers must also be root or hold
   `CAP_NET_BIND_SERVICE`.

**No TLS, as a trade-off.** WireGuard already provides encryption, integrity
and the identity of each machine, so tailnod skips TLS to stay dependency-free
and avoid managing certificates. A certificate generated by the hub and pinned
on clients would add three things: hub identity tied to the hub process rather
than the port (any program on the hub machine with `CAP_NET_BIND_SERVICE` can
take port 743 while the hub is down), independence from Tailscale's
coordination server after enrollment, and protection that doesn't rest on the
per-call Tailscale check.

### Where the chain is weakest

In rough order:

1. **Hidden inputs and heuristic warnings.** An agent can exploit these on its
   own: files it can rewrite, programs the warning list doesn't know, and
   `--tty` requests from a pseudo-terminal it controls. Judge what a command
   will read, not only what it says.
2. **The hub machine.** Root or the `tailnod` user there can approve anything
   and controls every later client install and upgrade. Treat it as a machine
   that holds root on every enrolled host.
3. **Installs and upgrades are trust-on-first-use.** Both run
   `tailscale ip -4 <hub>`, which the local Tailscale daemon answers from its
   peer list (which can include nodes shared in from other tailnets). They pipe
   the hub's `install.sh` to `bash` as root and rewrite the pinned settings.
   The installer's StableID and checksum come from that same hub, so they catch
   a corrupted download, not a wrong hub. Use your hub's exact name; port 743
   means only root or a `CAP_NET_BIND_SERVICE` process there can answer.
4. **Tailscale's coordination server and your Tailscale admin account,** which
   decide node keys, names and IDs.
5. **Your Telegram account and Telegram's servers.**

## Development

```bash
python3 -m unittest discover -s tests -v
shellcheck -s bash client/install.sh.in install-hub.sh
```

Python standard library only. The hub's version is in `tailnod/__init__.py`;
the client's is `VERSION` in `client/run`, bumped only when the client
(`client/run` or `client/install.sh.in`) changes, and never above the hub's. A
hub-only release therefore doesn't tell clients to upgrade. `tailnod-hub
--version` and `nod --version` print them. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

`MIN_CLIENT_VERSION` in `tailnod/hub.py` stays `None` unless a release fixes a
client-side security problem; then set it to that release, so older clients
must be upgraded before they can create requests. A test keeps it at or below
the client version. The `/v1` API only grows: new fields are optional, the
hub accepts any client at or above the floor, and clients newer than the hub
are accepted (so rolling the hub back is safe).

## License

MIT. See [LICENSE](LICENSE).
