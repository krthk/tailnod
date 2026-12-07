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

On an always-on machine in your tailnet, with Python 3.9+ and Tailscale:

```bash
git clone https://github.com/krthk/tailnod && cd tailnod
sudo ./install-hub.sh [--state-dir /path/to/existing/dir]
sudo tailnod-hub set-token                    # paste the BotFather token; input is hidden
sudo tailnod-hub set-approver <your-telegram-user-id>
# send /start to your bot from that Telegram account, then:
sudo tailnod-hub test
sudo systemctl enable --now tailnod-hub
```

The hub listens on TCP 743 on its Tailscale address. The port is deliberately
below 1024: no non-root process on the hub machine can take it over while the
hub is restarting and pretend to be the hub. The unit grants the service only
`CAP_NET_BIND_SERVICE` for this. In your tailnet policy, allow your own devices
to reach it, for example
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
- Uninstall: end the command with `| bash -s -- --uninstall'`, then
  `sudo tailnod-hub revoke <host>` on the hub.

Works with classic sudo and with sudo-rs (the installer writes one plain
`NOPASSWD` rule).

## Use

```bash
nod [--reason TEXT] [--ttl 10m] [--stdin] [--] COMMAND [ARGS...]
```

- Requests expire after 10 minutes by default (`--ttl`, at most 1 h). Each
  approval runs the command once.
- The command runs with a clean root environment in your current directory.
  Pagers are disabled.
- stdin is passed through only when it's a terminal. For piped input use
  `--stdin`; the approver is then told that the command reads input they can't
  see.
- There is no shell: pipes, redirects and globs are not interpreted. Write
  files with `… | nod --stdin tee FILE`.
- Ctrl-C (or SIGTERM) while waiting cancels the request.
- Once nod prints `nod: approved; running`, its exit status is the command's
  own. Before that, nod uses its own codes so scripts and agents can tell what
  happened: `64` bad usage, `69` hub unavailable, `75` no decision in time or
  too many open requests, `77` rejected (don't retry), `78` host not enrolled
  or revoked, or bad local config, `127` command not found (nothing was sent),
  `130` cancelled.

`nod --help` and `nod --version` work without sudo. The help has the full reference, including guidance
for coding agents: give a specific `--reason`, allow a tool timeout longer than
the TTL, and never resubmit a rejected command.

The approval message warns you about:
- shells, interpreters and wrappers, where the arguments don't show what will
  run;
- programs or file arguments that you, the user, could change after approval;
- piped stdin.

Hub administration:

```bash
sudo tailnod-hub hosts            # enrolled hosts
sudo tailnod-hub revoke HOST      # cut a host off
sudo tailnod-hub pending          # open requests
sudo tailnod-hub prune --days 180
```

In Telegram, `/pending` and `/hosts` give the same lists.

## What it protects against (and what it doesn't)

**Protects against:**
- a coding agent (or any process running as you) getting root without your
  explicit, per-command approval;
- the same agent forging approvals, results or audit records through the hub
  API;
- other tailnet devices (phones, devices shared with you) requesting or
  approving anything;
- anyone outside the tailnet reaching the hub;
- the bot token leaking from clients or command lines.

**Does not protect against:**
- someone who is already root on the hub or on a client;
- someone who controls your Telegram account (they can approve pending
  requests, but can't create them);
- an outage of the hub, Tailscale or Telegram. Normal `sudo` with your password
  keeps working.

Approving `bash -c …`, an editor, or a command that reads user-writable files is
approving whatever those turn out to do. The warnings point this out.

## Development

```bash
python3 -m unittest discover -s tests -v
shellcheck -s bash client/install.sh.in install-hub.sh
```

Python standard library only. The version lives in `tailnod/__init__.py` and
`client/run` (a test keeps them equal); `tailnod-hub --version` and
`nod --version` print it. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
