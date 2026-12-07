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

`nod --help` and `nod --version` work without sudo. The help has the full
reference, including guidance for coding agents: give a specific `--reason`,
allow a tool timeout longer than the TTL, and never resubmit a rejected command.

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
| An agent fakes an approval: forges hub replies, spoofs DNS or routes, sets proxy variables | The root helper ignores the caller's environment. It talks only to the pinned hub address, after the local Tailscale daemon confirms that address belongs to the hub's node. |
| An agent calls the hub API itself: fakes a result, cancels a request, fills the request slots | Every API call must come from the right node **and** carry that machine's token, which only root can read. |
| A non-root process on the hub machine poses as the hub while it restarts | The hub listens on a privileged port (743) that only root can open. |
| You approve the wrong thing | Hidden and control characters are shown visibly, and oversized requests are refused rather than cut off. Warnings flag shells, interpreters, piped input and files you could change after approval. |
| Other tailnet devices, or attackers on the LAN or internet | The hub accepts only nodes in its own tailnet, and only after enrollment, which you also approve in Telegram. It listens only on its Tailscale address. |
| The bot token leaks | It exists only on the hub and reaches the service as a systemd credential. It never appears in command lines, the environment, logs or clients. |

**Warned about, not prevented:**
- **Files changed after approval.** A command that reads a file you can write
  (`dpkg -i ./x.deb`, `bash script.sh`) can have that file swapped after you
  tap Approve.
- **Interactive programs.** Shells and editors on a terminal the agent controls
  can be driven by keystrokes after approval. Approve them only if you are at
  that terminal.

Approving `bash -c …`, an editor, or a command that reads user-writable files is
approving whatever those turn out to do.

**Not defended:**
- **Root on the hub machine, or a stolen Telegram account.** Either can approve
  requests that are already waiting, but can't create or alter them. The client
  runs the command it sent itself; the hub's reply never decides what runs.
- **Compromise of Tailscale or Telegram themselves, or root on a client.**
- **Outages of the hub, Tailscale or Telegram.** There are no approvals then,
  but normal `sudo` with your password keeps working.

### How the client–hub connection is secured

Plain HTTP, but only inside Tailscale's WireGuard tunnel, with three layers:

1. **Transport: WireGuard.** Traffic between the two machines' Tailscale keys
   is encrypted and tamper-proof. The hub listens only on its Tailscale
   address, so nothing on the LAN or internet can reach it.
2. **The hub checks the client.** On every request the hub asks its own
   Tailscale daemon which node the connection came from (`tailscale whois`).
   It requires an exact match on that node's permanent ID (StableID) and on its
   own tailnet; shared-in devices are refused. The request must also carry the
   machine's token: 256 random bits issued once at enrollment, stored
   root-only in `/etc/tailnod/token`. The hub keeps only its SHA-256 hash.
   The token is what stops a non-root process on an enrolled machine from using
   the API, even though its traffic comes from the right node.
3. **The client checks the hub.** `/etc/tailnod/client.json` pins the hub's
   IP, port and StableID. Before every request, the root helper asks the
   *local* Tailscale daemon whether that IP still belongs to that StableID. On a
   mismatch, or if Tailscale is down, it stops with exit 69. The privileged port
   adds a second guarantee: whatever answers must be root, or have been granted
   that one capability, as the hub's service is.

**Why no TLS.** WireGuard already provides encryption, integrity and the
identity of each machine. TLS would add certificates to manage without
covering anything in the threat model. The remaining gap TLS might close, a
local user posing as the hub, is closed by the privileged port.

### Where the chain is weakest

- **First install is trust-on-first-use.** The install command finds the hub
  by name (`tailscale ip -4 <hub>`) and downloads the installer over the
  tunnel. The installer's own checks (the hub's StableID and the client file's
  checksum) come from that same hub, so on first install they catch a corrupted
  download, not a fake hub. What protects first install is that only the hub's
  node can answer on the privileged port, and only a root process there. After
  enrollment, every request is pinned.
- **You trust Tailscale's coordination server**, which decides which keys
  belong to which node.
- **Root on the hub machine, or your Telegram account, can approve requests
  that are already waiting.** Turn on Telegram's two-step verification.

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
