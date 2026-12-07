"""tailnod-hub command line."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import pwd
import shutil
import signal
import sys
import time
from pathlib import Path

from . import __version__, tailscale
from .telegram import Bot, TelegramError

CONFIG_DIR = Path("/etc/tailnod-hub")
CONFIG_PATH = CONFIG_DIR / "config.json"
TOKEN_PATH = CONFIG_DIR / "bot.token"
SERVICE_USER = "tailnod"
LIB_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PORT = 743  # privileged: no local non-root process can take it while the hub is down
UNIT_PATH = Path("/etc/systemd/system/tailnod-hub.service")


def die(msg: str, code: int = 1) -> None:
    print(f"tailnod-hub: {msg}", file=sys.stderr)
    raise SystemExit(code)


def load_config() -> dict:
    try:
        cfg = json.loads(CONFIG_PATH.read_text())
    except FileNotFoundError:
        die(f"{CONFIG_PATH} missing; run `sudo tailnod-hub set-approver <telegram-user-id>`")
    except PermissionError:
        die(f"cannot read {CONFIG_PATH}; run as root or {SERVICE_USER}")
    for key in ("approver_id", "chat_id", "state_dir"):
        if key not in cfg:
            die(f"{CONFIG_PATH} lacks {key}")
    return cfg


def write_file(path: Path, data: str, mode: int, uid: int, gid: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.write(fd, data.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def require_root() -> None:
    if os.geteuid() != 0:
        die("this command must run as root (use sudo)")


def service_gid() -> int:
    try:
        return pwd.getpwnam(SERVICE_USER).pw_gid
    except KeyError:
        die(f"system user {SERVICE_USER} missing; run install-hub.sh first")
        raise


def read_token(path: Path) -> str:
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        die(f"{path} missing; run `sudo tailnod-hub set-token`")
        raise


def as_service_user(argv: list[str]) -> None:
    """Re-run a database command as the service user so DB files never become root-owned."""
    if os.geteuid() != 0:
        return
    runuser = shutil.which("runuser", path="/usr/sbin:/usr/bin:/sbin:/bin") or "/usr/sbin/runuser"
    os.execv(runuser, ["runuser", "-u", SERVICE_USER, "--", sys.executable, "-I",
                                   str(LIB_DIR / "bin" / "tailnod-hub"), *argv])


# ---- commands --------------------------------------------------------------------------


def cmd_set_token(args) -> None:
    require_root()
    if sys.stdin.isatty():
        token = getpass.getpass("Bot token (input hidden): ").strip()
    else:
        token = sys.stdin.readline().strip()
    try:
        me = Bot(token).call("getMe")
    except ValueError:
        die("that does not look like a bot token")
        raise
    except TelegramError as e:
        die(f"Telegram rejected the token: {e.description}")
        raise
    CONFIG_DIR.mkdir(mode=0o750, exist_ok=True)
    write_file(TOKEN_PATH, token + "\n", 0o600, 0, 0)
    print(f"Saved token for @{me.get('username')}. Restart the hub: sudo systemctl restart tailnod-hub")


def installed_state_dir() -> str | None:
    """The state directory install-hub.sh rendered into the unit, so set-approver needs no --state-dir."""
    try:
        for line in UNIT_PATH.read_text().splitlines():
            if line.startswith("ReadWritePaths="):
                return line.split("=", 1)[1].strip() or None
    except OSError:
        pass
    return None


def cmd_set_approver(args) -> None:
    require_root()
    gid = service_gid()
    cfg = {}
    if CONFIG_PATH.exists():
        cfg = json.loads(CONFIG_PATH.read_text())
    if args.telegram_user_id <= 0:
        die("the approver must be a Telegram user id (a positive number), not a group")
    cfg["approver_id"] = int(args.telegram_user_id)
    cfg["chat_id"] = int(args.telegram_user_id)  # the approver's private chat with the bot
    if args.port is not None:
        if not 1 <= args.port <= 65535:
            die("--port must be between 1 and 65535")
        if args.port >= 1024:
            print(f"warning: port {args.port} is unprivileged; a local non-root process could take it while the hub "
                  "is down and impersonate the hub. Prefer a port below 1024.", file=sys.stderr)
        cfg["port"] = args.port
    if args.state_dir:
        cfg["state_dir"] = str(Path(args.state_dir).resolve())
    cfg.setdefault("port", DEFAULT_PORT)
    cfg.setdefault("state_dir", installed_state_dir() or "/var/lib/tailnod-hub")
    CONFIG_DIR.mkdir(mode=0o750, exist_ok=True)
    os.chown(CONFIG_DIR, 0, gid)
    os.chmod(CONFIG_DIR, 0o750)
    write_file(CONFIG_PATH, json.dumps(cfg, indent=2) + "\n", 0o640, 0, gid)
    print(f"Approver {cfg['approver_id']}, chat {cfg['chat_id']}. Send /start to the bot from that account.")


def cmd_test(args) -> None:
    require_root()
    cfg = load_config()
    bot = Bot(read_token(TOKEN_PATH))
    try:
        bot.send(int(cfg["chat_id"]), "🔔 tailnod hub test message. If you can read this, approvals will reach you.")
    except TelegramError as e:
        die(f"send failed: {e.description} (did you send /start to the bot?)")
    print("Test message sent.")


def open_store(cfg: dict):
    from .store import Store

    state = Path(cfg["state_dir"])
    if not state.is_dir():
        die(f"state directory {state} does not exist (is its filesystem mounted?)")
    return Store(state / "hub.db")


def cmd_hosts(args) -> None:
    from .hub import UNKNOWN_CLIENT, client_outdated, served_client_version

    as_service_user(["hosts"])
    store = open_store(load_config())
    latest = served_client_version(LIB_DIR / "client")
    for h in store.hosts():
        tags = ",".join(json.loads(h["tags"])) or h["owner"]
        version = h["client_version"] or UNKNOWN_CLIENT
        if client_outdated(h["client_version"], latest):
            version += " (outdated)"
        seen = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["client_seen_at"])) if h["client_seen_at"] else "-"
        print(f"{h['name']}\t{tags}\t{h['stable_id']}\tclient {version}\tseen {seen}\t"
              f"enrolled {time.strftime('%Y-%m-%d', time.localtime(h['enrolled_at']))}")


def cmd_revoke(args) -> None:
    as_service_user(["revoke", args.host])
    store = open_store(load_config())
    deleted, names = store.revoke(args.host)
    if deleted:
        print(f"Revoked {names[0]}. Its token no longer works; re-run the installer there to enroll again.")
    elif names:
        die(f"ambiguous host: {', '.join(names)}; use the full name or StableID")
    else:
        die(f"no enrolled host matches {args.host}")


def cmd_pending(args) -> None:
    as_service_user(["pending"])
    store = open_store(load_config())
    for r in store.pending_requests():
        print(f"{r['id'][:8]}\t{r['status']}\t{r['host']}\t{' '.join(json.loads(r['argv']))}")


def cmd_prune(args) -> None:
    as_service_user(["prune", "--days", str(args.days)])
    if args.days < 1:
        die("--days must be at least 1")
    print(f"Deleted {open_store(load_config()).prune(args.days)} finished rows older than {args.days} days.")


def tailnet_identity(retry_for: float) -> tuple[str, str, str]:
    deadline = time.monotonic() + retry_for
    last = ""
    while True:
        try:
            status = tailscale.self_status()
            if status.get("BackendState") == "Running":
                ip = tailscale.self_ipv4()
                suffix = str(status.get("MagicDNSSuffix") or "").strip(".")
                # Same lookup the clients use to verify us.
                stable_id = tailscale.whois(ip).stable_id
                if ip and suffix and stable_id:
                    return ip, suffix, stable_id
            last = f"tailscale not ready (state={status.get('BackendState')})"
        except tailscale.TailscaleError as e:
            last = str(e)
        if time.monotonic() > deadline:
            die(f"tailscale unavailable: {last}")
        time.sleep(2)


def cmd_serve(args) -> None:
    from .hub import Hub, HubConfig, find_bind_device, log, serve
    from .store import Store

    if os.geteuid() == 0:
        die("refusing to serve as root; the systemd unit runs it as the tailnod user")
    cfg = load_config()
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if not cred_dir:
        die("no CREDENTIALS_DIRECTORY; run the hub through its systemd unit")
    token = read_token(Path(cred_dir) / "bot.token")
    ip, suffix, stable_id = tailnet_identity(retry_for=300)
    try:
        bind_device = find_bind_device(ip)
    except OSError as e:
        die(str(e))
    state = Path(cfg["state_dir"])
    if not state.is_dir():
        die(f"state directory {state} does not exist (is its filesystem mounted?)")
    hub = Hub(
        cfg=HubConfig(
            approver_id=int(cfg["approver_id"]),
            chat_id=int(cfg["chat_id"]),
            bind_ip=ip,
            port=int(cfg.get("port", DEFAULT_PORT)),
            tailnet_suffix=suffix,
            hub_stable_id=stable_id,
            client_dir=LIB_DIR / "client",
            bind_device=bind_device,
        ),
        store=Store(state / "hub.db"),
        bot=Bot(token),
        whois=tailscale.whois,
    )

    def on_term(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_term)
    try:
        rc = serve(hub)
    except KeyboardInterrupt:
        log("hub_signal")
        return
    if rc:
        sys.exit(rc)  # systemd (Restart=always) starts us again, binding the new interface


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="tailnod-hub", description="Telegram approval hub for tailnet sudo requests")
    p.add_argument("-V", "--version", action="version", version=f"tailnod-hub {__version__}")
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("serve", help="run the hub (used by systemd)").set_defaults(func=cmd_serve)
    sp.add_parser("set-token", help="store the bot token, read from stdin").set_defaults(func=cmd_set_token)
    a = sp.add_parser("set-approver", help="set the approving Telegram user (and chat)")
    a.add_argument("telegram_user_id", type=int)
    a.add_argument("--port", type=int)
    a.add_argument("--state-dir")
    a.set_defaults(func=cmd_set_approver)
    sp.add_parser("test", help="send a test message").set_defaults(func=cmd_test)
    sp.add_parser("hosts", help="list enrolled hosts").set_defaults(func=cmd_hosts)
    r = sp.add_parser("revoke", help="revoke a host")
    r.add_argument("host")
    r.set_defaults(func=cmd_revoke)
    sp.add_parser("pending", help="list open requests").set_defaults(func=cmd_pending)
    pr = sp.add_parser("prune", help="delete finished rows older than N days")
    pr.add_argument("--days", type=int, default=180)
    pr.set_defaults(func=cmd_prune)
    args = p.parse_args(argv)
    args.func(args)
