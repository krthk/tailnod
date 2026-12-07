"""tailnod hub: HTTP API on the tailnet, single Telegram poller, sweeper."""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import queue
import re
import array
import fcntl
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from . import __version__, render
from .store import START_GRACE, Store
from .tailscale import Peer, TailscaleError
from .telegram import Bot, TelegramError

HEX32 = re.compile(r"^[0-9a-f]{32}$")
MAX_BODY = 64 * 1024
MAX_ENROLL_BODY = 1024
READ_DEADLINE = 10  # seconds to receive a whole request (line, headers and body)
MAX_WAIT = 25
ENROLL_TTL = 600
ENROLL_COOLDOWN = 60
MAX_OPEN_PER_HOST = 3
MAX_TTL = 3600
MIN_TTL = 30
MAX_HANDLERS = 32
MAX_HANDLERS_PER_PEER = 8
# Raise only in a release that fixes a client-side security problem: from then on,
# older clients cannot create requests until the installer is rerun on them
# (in-flight requests, upgrades and enrollment keep working). A test keeps it
# at or below the served client's version.
MIN_CLIENT_VERSION: str | None = None
VERSION_RE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}")  # ASCII digits only
UPDATE_NUDGE_GRACE = 24 * 3600  # after the hub is upgraded, time to upgrade clients before a reminder
UPDATE_NUDGE_REPEAT = 7 * 24 * 3600
UNKNOWN_CLIENT = "0.2.0 or older"  # clients before 0.2.1 do not report a version
# The bot's chat commands: handled in handle_message, shown in the approver's menu.
BOT_COMMANDS = [
    ("pending", "Open requests waiting for a decision"),
    ("hosts", "Enrolled hosts and their client versions"),
]
TTY_WARNING = ("a terminal is attached (--tty): whoever controls it can type input you cannot see; "
               "approve only if you are at that terminal")
DEVICE_WATCH_INTERVAL = 10.0  # seconds between checks that the bound interface is still the same
SIOCGIFCONF = 0x8912
IFNAMSIZ = 16
IFREQ_SIZE = 40 if struct.calcsize("P") == 8 else 32  # sizeof(struct ifreq) on Linux


def parse_version(value: Any) -> tuple[int, int, int] | None:
    if isinstance(value, str) and VERSION_RE.fullmatch(value):
        major, minor, patch = (int(x) for x in value.split("."))
        return major, minor, patch
    return None


CLIENT_VERSION_LINE = re.compile(rb'^VERSION = "([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})"$', re.M)


def served_client_version(client_dir: Path) -> str:
    """The version of the client file this hub serves. It moves only when the client
    (client/run or the installer) changes, so a hub-only release nags nobody."""
    m = CLIENT_VERSION_LINE.search((client_dir / "run").read_bytes())
    if not m:
        raise ValueError("client/run has no VERSION line")
    return m.group(1).decode()


def client_outdated(reported: str | None, latest: str) -> bool:
    """Older than latest; an unknown version counts as old, a newer one never does."""
    have = parse_version(reported)
    return have is None or have < (parse_version(latest) or (0, 0, 0))


def log(event: str, **fields: Any) -> None:
    print(json.dumps({"event": event, **fields}, sort_keys=True, default=str), flush=True)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class HTTPError(Exception):
    def __init__(self, status: int, message: str, **extra: Any):
        self.status = status
        self.message = message
        self.extra = extra


@dataclass
class HubConfig:
    approver_id: int
    chat_id: int
    bind_ip: str
    port: int
    tailnet_suffix: str
    hub_stable_id: str
    client_dir: Path  # holds `run` and `install.sh.in`
    bind_device: str | None = None  # accept connections only from this interface (SO_BINDTODEVICE)


@dataclass
class Hub:
    cfg: HubConfig
    store: Store
    bot: Bot
    whois: Callable[[str], Peer]
    changed: threading.Condition = field(default_factory=threading.Condition)
    edits: "queue.Queue[tuple[str, str]]" = field(default_factory=queue.Queue)
    stop: threading.Event = field(default_factory=threading.Event)

    # ---- shared helpers ------------------------------------------------------

    def notify(self, kind: str | None = None, ident: str | None = None) -> None:
        if kind and ident:
            self.edits.put((kind, ident))
        with self.changed:
            self.changed.notify_all()

    def wait_for(self, read: Callable[[], Any], done: Callable[[Any], bool], wait: float) -> Any:
        """Long-poll: return read() once done(value) holds or `wait` seconds pass."""
        deadline = time.monotonic() + wait
        with self.changed:
            while True:
                value = read()
                remaining = deadline - time.monotonic()
                if done(value) or remaining <= 0 or self.stop.is_set():
                    return value
                self.changed.wait(min(remaining, 5.0))

    def peer_for(self, addr: str) -> Peer:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            raise HTTPError(403, "bad peer address")
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        try:
            peer = self.whois(str(ip))
        except TailscaleError:
            raise HTTPError(403, "not a tailnet peer")
        if not peer.in_tailnet(self.cfg.tailnet_suffix):
            raise HTTPError(403, "peer is not in this tailnet")
        return peer

    def authenticate(self, peer: Peer, auth_header: str | None):
        host = self.store.host(peer.stable_id)
        if not host:
            raise HTTPError(401, "host is not enrolled")
        token = ""
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
        if not token or not hmac.compare_digest(token_hash(token), host["token_hash"]):
            raise HTTPError(401, "bad host token")
        return host

    # ---- telegram rendering ---------------------------------------------------

    def refresh(self, kind: str, ident: str) -> None:
        if kind == "req":
            row = self.store.request(ident)
            if row and row["msg_id"]:
                self.bot.edit(self.cfg.chat_id, row["msg_id"], render.request_text(row), render.request_buttons(row))
        elif kind == "enr":
            row = self.store.enrollment(ident)
            if row and row["msg_id"]:
                self.bot.edit(self.cfg.chat_id, row["msg_id"], render.enrollment_text(row), render.enrollment_buttons(row))

    def edit_worker(self) -> None:
        """Serialise message edits; always render from the current DB row."""
        while not self.stop.is_set():
            try:
                job = self.edits.get(timeout=1)
            except queue.Empty:
                continue
            pending = {job}
            while True:  # coalesce queued duplicates
                try:
                    pending.add(self.edits.get_nowait())
                except queue.Empty:
                    break
            for kind, ident in pending:
                try:
                    self.refresh(kind, ident)
                except TelegramError as e:
                    log("telegram_edit_failed", kind=kind, id=ident, status=e.status, error=e.description)
                    if e.retry_after:
                        self.stop.wait(min(int(e.retry_after), 60))
                        self.edits.put((kind, ident))

    # ---- API: enrollment ------------------------------------------------------

    def api_enroll(self, peer: Peer, body: dict) -> tuple[int, dict]:
        enroll_id = body.get("enroll_id")
        if not isinstance(enroll_id, str) or not HEX32.match(enroll_id):
            raise HTTPError(400, "enroll_id must be 32 lowercase hex characters")
        result = self.store.create_enrollment(enroll_id, peer, ENROLL_TTL, ENROLL_COOLDOWN)
        if result == "enrolled":
            raise HTTPError(409, "host is already enrolled; revoke it on the hub first")
        if result == "pending":
            raise HTTPError(409, "an enrollment for this host is already pending")
        if result == "cooldown":
            raise HTTPError(429, "enrollment was just rejected; try again in a minute")
        if result != "created":
            raise HTTPError(409, "duplicate enroll_id")
        row = self.store.enrollment(enroll_id)
        try:
            msg = self.bot.send(self.cfg.chat_id, render.enrollment_text(row), render.enrollment_buttons(row))
        except TelegramError as e:
            self.store.set_enrollment_msg(enroll_id, None, failed=True)
            log("telegram_send_failed", kind="enroll", status=e.status, error=e.description)
            raise HTTPError(502, "could not reach Telegram")
        self.store.set_enrollment_msg(enroll_id, msg["message_id"])
        if self.store.enrollment(enroll_id)["status"] != "pending":  # decided while we were sending
            self.notify("enr", enroll_id)
        log("enroll_requested", host=peer.name, stable_id=peer.stable_id, owner=peer.owner, tags=list(peer.tags))
        return 202, {"status": "pending", "expires_in": ENROLL_TTL}

    def api_enroll_status(self, peer: Peer, enroll_id: str, wait: float) -> tuple[int, dict]:
        row = self.store.enrollment(enroll_id)
        if not row or row["stable_id"] != peer.stable_id:
            raise HTTPError(404, "no such enrollment")
        row = self.wait_for(lambda: self.store.enrollment(enroll_id), lambda r: r["status"] != "pending", wait)
        if row["status"] == "approved":
            token = self.store.collect_enrollment_token(enroll_id)
            if token:
                log("enroll_collected", host=row["name"], stable_id=row["stable_id"])
                self.notify("enr", enroll_id)
                return 200, {"status": "approved", "token": token}
        return 200, {"status": row["status"]}

    # ---- API: requests ----------------------------------------------------------

    def api_create(self, peer: Peer, host, body: dict, client_version: str | None = None) -> tuple[int, dict]:
        floor = parse_version(MIN_CLIENT_VERSION)
        have = parse_version(client_version)
        if floor and (have is None or have < floor):
            raise HTTPError(426, f"this tailnod client ({client_version if have else UNKNOWN_CLIENT}) is older than "
                            f"the minimum {MIN_CLIENT_VERSION}; rerun the tailnod installer on this host",
                            min_client=MIN_CLIENT_VERSION, latest_client=self.latest_client)
        r = validate_request(body)
        now = self.store.now()
        r.update(stable_id=peer.stable_id, host=peer.short_name, created_at=now, expires_at=now + r.pop("ttl"))
        preview = dict(r, argv=json.dumps(r["argv"]), warnings=json.dumps(r["warnings"]), status="pending",
                       decided_by=None, decided_at=None, exit_code=None)
        text = render.request_text(preview)
        if len(text) > render.MAX_RENDERED:
            raise HTTPError(400, "request too large to display in full; shorten the command or reason")
        result = self.store.create_request(r, MAX_OPEN_PER_HOST)
        if result == "limit":
            raise HTTPError(429, f"at most {MAX_OPEN_PER_HOST} open requests per host")
        if result != "created":
            raise HTTPError(409, "duplicate request id")
        try:
            msg = self.bot.send(self.cfg.chat_id, text, render.request_buttons(preview))
        except TelegramError as e:
            self.store.transition(r["id"], ("pending",), "failed")
            log("telegram_send_failed", kind="request", id=r["id"], status=e.status, error=e.description)
            raise HTTPError(502, "could not reach Telegram; use sudo instead")
        self.store.set_request_msg(r["id"], msg["message_id"])
        if self.store.request(r["id"])["status"] != "pending":  # changed while we were sending
            self.notify("req", r["id"])
        log("request_created", id=r["id"], host=peer.name, user=r["user"], argv=r["argv"], cwd=r["cwd"],
            reason=r["reason"], warnings=r["warnings"])
        return 201, {"status": "pending", "expires_at": r["expires_at"], "latest_client": self.latest_client}

    def own_request(self, peer: Peer, request_id: str):
        row = self.store.request(request_id) if HEX32.match(request_id) else None
        if not row or row["stable_id"] != peer.stable_id:
            raise HTTPError(404, "no such request")
        return row

    def api_status(self, peer: Peer, request_id: str, wait: float) -> tuple[int, dict]:
        self.own_request(peer, request_id)

        def read():
            row = self.store.request(request_id)
            if row["status"] == "pending" and row["expires_at"] <= self.store.now():
                if self.store.transition(request_id, ("pending",), "expired"):
                    self.notify("req", request_id)
                row = self.store.request(request_id)
            return row

        row = self.wait_for(read, lambda r: r["status"] != "pending", wait)
        return 200, {"status": row["status"], "expires_at": row["expires_at"]}

    def api_cancel(self, peer: Peer, request_id: str) -> tuple[int, dict]:
        self.own_request(peer, request_id)
        if self.store.transition(request_id, ("pending", "approved"), "cancelled", finished_at=self.store.now()):
            log("request_cancelled", id=request_id, host=peer.name)
            self.notify("req", request_id)
        return 200, {"status": self.store.request(request_id)["status"]}

    def api_started(self, peer: Peer, request_id: str) -> tuple[int, dict]:
        row = self.own_request(peer, request_id)
        now = self.store.now()
        if row["status"] == "running":
            return 200, {"status": "running"}
        if row["status"] == "approved":
            if now > max(row["expires_at"], (row["decided_at"] or 0) + START_GRACE):
                if self.store.transition(request_id, ("approved",), "expired"):
                    self.notify("req", request_id)
                raise HTTPError(409, "approval expired before the command started")
            if self.store.transition(request_id, ("approved",), "running", started_at=now):
                log("request_started", id=request_id, host=peer.name)
                self.notify("req", request_id)
                return 200, {"status": "running"}
        raise HTTPError(409, f"request is {self.store.request(request_id)['status']}")

    def api_result(self, peer: Peer, request_id: str, body: dict) -> tuple[int, dict]:
        self.own_request(peer, request_id)
        code = body.get("exit_code")
        if not isinstance(code, int) or isinstance(code, bool) or not -1000 < code < 1000:
            raise HTTPError(400, "exit_code must be an integer")
        if not self.store.transition(request_id, ("running",), "done", exit_code=code, finished_at=self.store.now()):
            raise HTTPError(409, f"request is {self.store.request(request_id)['status']}")
        log("request_finished", id=request_id, host=peer.name, exit_code=code)
        self.notify("req", request_id)
        return 200, {"status": "done"}

    # ---- installer --------------------------------------------------------------

    @property
    def latest_client(self) -> str:
        return served_client_version(self.cfg.client_dir)

    def client_bytes(self) -> bytes:
        return (self.cfg.client_dir / "run").read_bytes()

    def install_script(self) -> bytes:
        template = (self.cfg.client_dir / "install.sh.in").read_text()
        values = {
            "@HUB_IP@": self.cfg.bind_ip,
            "@HUB_PORT@": str(self.cfg.port),
            "@HUB_STABLE_ID@": self.cfg.hub_stable_id,
            "@RUN_SHA256@": hashlib.sha256(self.client_bytes()).hexdigest(),
            "@CLIENT_VERSION@": self.latest_client,
        }
        for k, v in values.items():
            if not re.fullmatch(r"[A-Za-z0-9.:_-]+", v):
                raise HTTPError(500, "refusing to render installer with unexpected value")
            template = template.replace(k, v)
        return template.encode()

    # ---- telegram poller ----------------------------------------------------------

    def handle_update(self, upd: dict) -> None:
        cq = upd.get("callback_query")
        if cq:
            self.handle_callback(cq)
            return
        msg = upd.get("message") or {}
        sender = (msg.get("from") or {}).get("id")
        chat = msg.get("chat") or {}
        if sender != self.cfg.approver_id or chat.get("id") != self.cfg.chat_id or chat.get("type") != "private":
            return
        text = str(msg.get("text") or "").strip().split("@", 1)[0]
        if text == "/pending":
            lines = [
                f"{r['status']}: {render.esc(r['host'])} · <code>"
                f"{html.escape(render.command_line(json.loads(r['argv']))[:200], quote=False)}</code>"
                for r in self.store.pending_requests()
            ]
            self.bot.send(self.cfg.chat_id, clip_lines(lines) or "Nothing pending.")
        elif text == "/hosts":
            lines = [f"{render.esc(h['name'])} · client {render.esc(h['client_version'] or UNKNOWN_CLIENT)}"
                     f"{' (outdated)' if client_outdated(h['client_version'], self.latest_client) else ''}"
                     f"{' · seen ' + ago(self.store.now() - h['client_seen_at']) if h['client_seen_at'] else ''}"
                     f" · enrolled {time.strftime('%Y-%m-%d', time.localtime(h['enrolled_at']))}"
                     for h in self.store.hosts()]
            self.bot.send(self.cfg.chat_id, clip_lines(lines) or "No hosts enrolled.")
        elif text == "/start":
            self.bot.send(self.cfg.chat_id, "tailnod hub is running. Commands: "
                          + ", ".join(f"/{name}" for name, _ in BOT_COMMANDS))

    def handle_callback(self, cq: dict) -> None:
        cb_id = cq.get("id", "")
        sender = (cq.get("from") or {}).get("id")
        msg = cq.get("message") or {}
        chat_info = msg.get("chat") or {}
        chat = chat_info.get("id")
        if sender != self.cfg.approver_id or chat != self.cfg.chat_id or chat_info.get("type") != "private":
            self.bot.answer_callback(cb_id, "Not authorized", alert=True)
            log("callback_unauthorized", sender=sender, chat=chat)
            return
        data = str(cq.get("data") or "")
        kind, _, ident = data.partition(":")
        if kind not in ("a", "r", "e", "x") or not HEX32.match(ident):
            self.bot.answer_callback(cb_id, "Unknown action")
            return
        uname = (cq.get("from") or {}).get("username")
        who = f"@{uname}" if uname else str(sender)
        if kind in ("a", "r"):
            row = self.store.request(ident)
            if not row:
                self.bot.answer_callback(cb_id, "Unknown request")
                return
            now = self.store.now()
            if row["status"] == "pending" and row["expires_at"] <= now:
                self.store.transition(ident, ("pending",), "expired")
                answer = "Expired"
            elif kind == "a" and self.store.transition(ident, ("pending",), "approved", decided_at=now, decided_by=f"approved by {who}"):
                answer = "Approved"
                log("request_approved", id=ident, host=row["host"], by=sender)
            elif kind == "r" and self.store.transition(ident, ("pending",), "rejected", decided_at=now, decided_by=f"rejected by {who}"):
                answer = "Rejected"
                log("request_rejected", id=ident, host=row["host"], by=sender)
            else:
                answer = f"Already {self.store.request(ident)['status']}"
            self.bot.answer_callback(cb_id, answer)
            self.notify("req", ident)
        else:
            token = secrets.token_hex(32) if kind == "e" else None
            result = self.store.decide_enrollment(ident, kind == "e", token, token_hash(token) if token else None)
            answer = {"approved": "Enrolled", "rejected": "Rejected", "expired": "Expired", "missing": "Unknown enrollment",
                      "failed": "Host already enrolled"}.get(result, f"Already {result}")
            log("enroll_decided", id=ident, result=result, by=sender)
            self.bot.answer_callback(cb_id, answer)
            self.notify("enr", ident)

    def register_commands(self) -> bool:
        """Put BOT_COMMANDS in the approver's private-chat menu. True once Telegram accepted it."""
        try:
            self.bot.set_commands(BOT_COMMANDS, self.cfg.chat_id)
        except TelegramError as e:
            log("telegram_commands_failed", status=e.status, error=e.description)
            return False
        log("telegram_commands_set", commands=[name for name, _ in BOT_COMMANDS])
        return True

    def poller(self) -> None:
        offset_s = self.store.kv_get("tg_offset")
        offset = int(offset_s) if offset_s else None
        backoff = 1.0
        commands_set = False
        while not self.stop.is_set():
            if not commands_set:  # retried each poll until Telegram is reachable
                commands_set = self.register_commands()
            try:
                updates = self.bot.get_updates(offset)
                backoff = 1.0
            except TelegramError as e:
                if e.conflict:
                    log("telegram_conflict", error="another process is polling this bot token (HTTP 409)")
                else:
                    log("telegram_poll_failed", status=e.status, error=e.description)
                delay = float(e.retry_after) if e.retry_after else backoff
                backoff = min(backoff * 2, 60.0)
                self.stop.wait(min(delay, 60.0))
                continue
            for upd in updates:
                try:
                    self.handle_update(upd)
                except TelegramError as e:
                    log("telegram_handle_failed", status=e.status, error=e.description)
                except Exception as e:  # never let one bad update kill the poller
                    log("update_failed", error=f"{type(e).__name__}: {e}")
                offset = int(upd["update_id"]) + 1
                self.store.kv_set("tg_offset", str(offset))

    def sweeper(self, interval: float = 30.0) -> None:
        while not self.stop.wait(interval):
            try:
                reqs, enrs = self.store.sweep()
            except Exception as e:
                log("sweep_failed", error=f"{type(e).__name__}: {e}")
                continue
            for rid in reqs:
                log("request_swept", id=rid, status=self.store.request(rid)["status"])
                self.notify("req", rid)
            for eid in enrs:
                self.notify("enr", eid)
            try:
                self.nudge_outdated()
            except Exception as e:
                log("update_nudge_failed", error=f"{type(e).__name__}: {e}")

    def nudge_outdated(self) -> None:
        """Tell the approver about hosts on an older client: once a host newly falls behind
        (after a grace period from the hub's upgrade), then at most weekly. Never installs anything."""
        now = self.store.now()
        raw = self.store.kv_get("update_nudge")
        try:
            state = json.loads(raw or "{}")
        except ValueError:
            state = {}
        latest = self.latest_client
        if not isinstance(state, dict) or state.get("latest") != latest:
            state = {"latest": latest, "since": now, "notified": [], "sent_at": 0}
        outdated = sorted(f"{h['name']} {h['client_version'] or UNKNOWN_CLIENT}"
                          for h in self.store.hosts() if client_outdated(h["client_version"], latest))
        # Forget hosts that caught up, so one that falls behind again is reported again.
        state["notified"] = [x for x in state["notified"] if x in outdated]
        if not outdated:
            state["sent_at"] = 0
        elif now - state["since"] >= UPDATE_NUDGE_GRACE:
            new = set(outdated) - set(state["notified"])
            if new or now - state["sent_at"] >= UPDATE_NUDGE_REPEAT:
                lines = clip_lines([f"• {render.esc(x)}" for x in outdated], render.MAX_RENDERED - 200)
                self.bot.send(self.cfg.chat_id, f"⬆️ tailnod client {render.esc(latest)} is on the hub. These hosts run an "
                              f"older client:\n{lines}\nRerun the installer on each (it needs real sudo).")
                log("update_nudge", latest=latest, outdated=outdated)
                state.update(notified=outdated, sent_at=now)
        encoded = json.dumps(state)
        if encoded != raw:  # the sweeper calls this every 30 s: write only on change
            self.store.kv_set("update_nudge", encoded)


def ago(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit} ago"
    return "just now"


def clip_lines(lines: list[str], limit: int = render.MAX_RENDERED) -> str:
    out, used = [], 0
    for i, line in enumerate(lines):
        if used + len(line) + 1 > limit:
            out.append(f"… and {len(lines) - i} more")
            break
        out.append(line)
        used += len(line) + 1
    return "\n".join(out)


def validate_request(body: dict) -> dict:
    def s(key: str, limit: int, allow_empty: bool = False) -> str:
        v = body.get(key)
        if not isinstance(v, str) or len(v) > limit or (not v and not allow_empty):
            raise HTTPError(400, f"{key} must be a string of at most {limit} characters")
        return v

    rid = s("id", 32)
    if not HEX32.match(rid):
        raise HTTPError(400, "id must be 32 lowercase hex characters")
    argv = body.get("argv")
    if (not isinstance(argv, list) or not 1 <= len(argv) <= 256
            or not all(isinstance(a, str) and len(a) <= 4096 for a in argv) or not argv[0].startswith("/")):
        raise HTTPError(400, "argv must be a non-empty list of strings starting with an absolute path")
    warnings = body.get("warnings", [])
    if not isinstance(warnings, list) or len(warnings) > 12 or not all(isinstance(w, str) and len(w) <= 300 for w in warnings):
        raise HTTPError(400, "warnings must be a short list of strings")
    ttl = body.get("ttl")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not MIN_TTL <= ttl <= MAX_TTL:
        raise HTTPError(400, f"ttl must be between {MIN_TTL} and {MAX_TTL} seconds")
    stdin = body.get("stdin")
    if stdin not in ("tty", "none", "piped"):
        raise HTTPError(400, "stdin must be tty, none or piped")
    if stdin == "tty" and TTY_WARNING not in warnings:
        # Added here, not trusted to the client: clients before 0.2 passed a terminal silently.
        warnings = [*warnings, TTY_WARNING]
    real_path = s("real_path", 4096)
    if not real_path.startswith("/"):
        raise HTTPError(400, "real_path must be absolute")
    return {
        "id": rid,
        "user": s("user", 64),
        "cwd": s("cwd", 4096),
        "argv": argv,
        "real_path": real_path,
        "reason": s("reason", 500, allow_empty=True),
        "warnings": warnings,
        "ttl": ttl,
        "stdin": stdin,
    }


# ---- network interfaces ------------------------------------------------------------
# Plain ioctls on an AF_INET socket: the unit's RestrictAddressFamilies= has no
# AF_NETLINK, which socket.if_nameindex() would need.


def parse_ifconf(buf: bytes) -> list[tuple[str, str]]:
    """(device, IPv4) pairs from a SIOCGIFCONF buffer; alias labels (eth0:1) map to their device."""
    out = []
    for off in range(0, len(buf) - IFREQ_SIZE + 1, IFREQ_SIZE):
        name = buf[off:off + IFNAMSIZ].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        dev = name.partition(":")[0]
        family = struct.unpack_from("H", buf, off + IFNAMSIZ)[0]
        if family == socket.AF_INET and dev:
            addr = socket.inet_ntoa(buf[off + IFNAMSIZ + 4:off + IFNAMSIZ + 8])
            out.append((dev, addr))
    return out


def ipv4_interfaces(size: int = 4096) -> list[tuple[str, str]]:
    """Every (device, IPv4 address) on this host, secondary addresses included."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while True:
            buf = array.array("B", bytes(size))
            addr, _ = buf.buffer_info()
            ifconf = struct.pack("iP", size, addr)
            used = struct.unpack("iP", fcntl.ioctl(sock.fileno(), SIOCGIFCONF, ifconf))[0]
            if used + IFREQ_SIZE <= size or size >= 1 << 20:  # room to spare: nothing was cut off
                return parse_ifconf(buf.tobytes()[:used])
            size *= 2


def find_bind_device(ip: str, interfaces: Callable[[], list[tuple[str, str]]] = ipv4_interfaces) -> str:
    devices = sorted({dev for dev, addr in interfaces() if addr == ip})
    if len(devices) != 1:
        found = ", ".join(devices) or "none"
        raise OSError(f"expected exactly one network interface holding {ip}, found {found} "
                      "(tailscaled must use a kernel TUN device, not userspace networking)")
    if not 0 < len(devices[0].encode("utf-8", "surrogateescape")) < IFNAMSIZ:
        raise OSError(f"bad interface name {devices[0]!r}")
    return devices[0]


def check_bind_device(dev: str, ifindex: int, ip: str) -> str | None:
    """Why the listener's interface binding went stale, or None if it still holds."""
    try:
        if socket.if_nametoindex(dev) != ifindex:
            return "interface was recreated"
    except OSError:
        return "interface disappeared"
    if (dev, ip) not in ipv4_interfaces():
        return "interface no longer holds the address"
    return None


# ---- HTTP plumbing -----------------------------------------------------------------


class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, hub: Hub):
        self.hub = hub
        self.slots = threading.BoundedSemaphore(MAX_HANDLERS)
        self.per_peer: dict[str, int] = {}
        self.per_peer_lock = threading.Lock()
        self.bound_ifindex: int | None = None
        self.stale_binding = ""  # set (before shutdown) when the interface binding went stale
        super().__init__(addr, handler)

    def server_bind(self):
        # Bound to the Tailscale interface, the kernel refuses connections that
        # arrive on any other interface (a LAN host routing 100.x via our LAN
        # address) before they reach this process. Local connections still
        # arrive: their route's interface is the one owning the address.
        dev = self.hub.cfg.bind_device
        if dev:
            # Index first: if the device is recreated mid-bind, the watchdog sees a mismatch.
            self.bound_ifindex = socket.if_nametoindex(dev)
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode("utf-8", "surrogateescape"))
            except PermissionError:
                raise OSError(f"cannot bind the listener to {dev} (SO_BINDTODEVICE needs Linux 5.7 or later)") from None
        super().server_bind()
        if dev and socket.if_nametoindex(dev) != self.bound_ifindex:
            raise OSError(f"{dev} was recreated during startup")

    def _reject(self, request) -> None:
        try:
            request.settimeout(1.0)
            request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        self.shutdown_request(request)

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.per_peer_lock:  # one peer may not take all the slots
            full = self.per_peer.get(ip, 0) >= MAX_HANDLERS_PER_PEER
            if not full:
                self.per_peer[ip] = self.per_peer.get(ip, 0) + 1
        if full:
            return self._reject(request)
        if not self.slots.acquire(blocking=False):
            self._release_peer(ip)
            return self._reject(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            self._release_peer(ip)
            raise

    def _release_peer(self, ip: str) -> None:
        with self.per_peer_lock:
            n = self.per_peer.get(ip, 1) - 1
            if n > 0:
                self.per_peer[ip] = n
            else:
                self.per_peer.pop(ip, None)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()
            self._release_peer(client_address[0])


class Handler(BaseHTTPRequestHandler):
    server: BoundedServer
    protocol_version = "HTTP/1.1"
    timeout = 10  # socket timeout per read; long-polls wait in the hub, not on the socket
    server_version = f"tailnod-hub/{__version__}"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet; state changes are logged by the hub
        pass

    def setup(self) -> None:
        super().setup()
        self.close_connection = True  # one request per connection, whatever the method
        # `timeout` bounds each read; this bounds the whole request, so a client that
        # trickles bytes cannot hold a slot. Cancelled once the request is read.
        self._read_timer = threading.Timer(READ_DEADLINE, self._read_expired)
        self._read_timer.daemon = True
        self._read_timer.start()

    def _read_expired(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _request_read(self) -> None:
        self._read_timer.cancel()

    def finish(self) -> None:
        self._read_timer.cancel()
        super().finish()

    def _send(self, status: int, payload: Any, ctype: str = "application/json") -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self, limit: int = MAX_BODY) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise HTTPError(400, "bad Content-Length")
        if length < 0 or length > limit:
            raise HTTPError(413, "bad request body length")
        if not length:
            self._request_read()
            return {}
        raw = self.rfile.read(length)
        self._request_read()
        if len(raw) != length:
            raise HTTPError(400, "incomplete request body")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            raise HTTPError(400, "body must be JSON")
        if not isinstance(body, dict):
            raise HTTPError(400, "body must be a JSON object")
        return body

    def _dispatch(self, method: str) -> None:
        hub = self.server.hub
        try:
            url = urlsplit(self.path)
            parts = [p for p in url.path.split("/") if p]
            qs = parse_qs(url.query)
            try:
                wait = max(0.0, min(float(qs.get("wait", ["0"])[0]), MAX_WAIT))
            except ValueError:
                wait = 0.0
            peer = hub.peer_for(self.client_address[0])
            if method != "POST":
                self._request_read()
            auth = self.headers.get("Authorization")

            if method == "GET" and parts == ["install.sh"]:
                return self._send(200, hub.install_script(), "text/x-shellscript; charset=utf-8")
            if method == "GET" and parts == ["run"]:
                return self._send(200, hub.client_bytes(), "text/x-python; charset=utf-8")
            if parts[:1] != ["v1"]:
                raise HTTPError(404, "not found")
            rest = parts[1:]
            if method == "POST" and rest == ["enroll"]:
                return self._send(*hub.api_enroll(peer, self._body(MAX_ENROLL_BODY)))
            if method == "GET" and len(rest) == 2 and rest[0] == "enroll" and HEX32.match(rest[1]):
                return self._send(*hub.api_enroll_status(peer, rest[1], wait))

            host = hub.authenticate(peer, auth)  # before reading any body
            client_version = self.headers.get("X-Tailnod-Client")
            if parse_version(client_version):  # informational; never overwritten by a call without it
                hub.store.record_client(host["stable_id"], client_version)
            body = self._body() if method == "POST" else {}
            if method == "GET" and rest == ["ping"]:
                return self._send(200, {"ok": True, "host": host["name"], "latest_client": hub.latest_client,
                                        "min_client": MIN_CLIENT_VERSION})
            if method == "POST" and rest == ["requests"]:
                return self._send(*hub.api_create(peer, host, body, client_version))
            if len(rest) >= 2 and rest[0] == "requests":
                rid = rest[1]
                if method == "GET" and len(rest) == 2:
                    return self._send(*hub.api_status(peer, rid, wait))
                if method == "POST" and len(rest) == 3:
                    if rest[2] == "cancel":
                        return self._send(*hub.api_cancel(peer, rid))
                    if rest[2] == "started":
                        return self._send(*hub.api_started(peer, rid))
                    if rest[2] == "result":
                        return self._send(*hub.api_result(peer, rid, body))
            raise HTTPError(404, "not found")
        except HTTPError as e:
            if e.status >= 401:
                log("http_refused", status=e.status, error=e.message, peer=self.client_address[0], path=self.path[:100])
            try:
                self._send(e.status, {"error": e.message, **e.extra})
            except OSError:  # e.g. the read deadline already closed the connection
                pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            log("http_error", error=f"{type(e).__name__}: {e}", path=self.path[:100])
            try:
                self._send(500, {"error": "internal error"})
            except OSError:
                pass

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _not_allowed(self):
        self._request_read()
        self._send(405, {"error": "method not allowed"})

    do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed


def unprivileged_port_start() -> int:
    try:
        return int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
    except (OSError, ValueError):
        return 1024


def watch_bind_device(server: BoundedServer, hub: Hub, interval: float = DEVICE_WATCH_INTERVAL,
                      check: Callable[[str, int, str], str | None] = check_bind_device) -> None:
    """Shut the server down, setting server.stale_binding, if its interface binding goes stale.

    The binding is by interface index. When tailscaled restarts it recreates its
    TUN device with a new index, and the listener would silently stop receiving.
    Exiting lets systemd restart the hub, which binds again.
    """
    dev, ifindex = hub.cfg.bind_device, server.bound_ifindex
    if not dev or ifindex is None:
        return
    while not hub.stop.wait(interval):
        try:
            reason = check(dev, ifindex, hub.cfg.bind_ip)
        except OSError as e:
            reason = f"check failed: {e}"
        if hub.stop.is_set():  # stopping anyway (SIGTERM): not a stale binding
            return
        if reason:
            log("bind_device_changed", device=dev, bind=hub.cfg.bind_ip, reason=reason)
            server.stale_binding = reason
            hub.stop.set()
            server.shutdown()
            return


def serve(hub: Hub) -> int:
    """Run until stopped; 1 if the interface binding went stale (restart to rebind), else 0."""
    server = BoundedServer((hub.cfg.bind_ip, hub.cfg.port), Handler, hub)
    threads = [
        threading.Thread(target=hub.poller, name="poller", daemon=True),
        threading.Thread(target=hub.sweeper, name="sweeper", daemon=True),
        threading.Thread(target=hub.edit_worker, name="edits", daemon=True),
        threading.Thread(target=watch_bind_device, args=(server, hub, DEVICE_WATCH_INTERVAL, check_bind_device),
                         name="device-watch", daemon=True),
    ]
    for t in threads:
        t.start()
    log("hub_started", bind=f"{hub.cfg.bind_ip}:{hub.cfg.port}", device=hub.cfg.bind_device,
        tailnet=hub.cfg.tailnet_suffix)
    if hub.cfg.port >= unprivileged_port_start():
        log("warning", message=f"port {hub.cfg.port} is unprivileged: a local non-root process could take it "
            "while the hub is down and impersonate it; use a port below 1024 (set-approver --port 743)")
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        hub.stop.set()
        hub.notify()
        server.server_close()
        log("hub_stopped", restart=bool(server.stale_binding))
    return 1 if server.stale_binding else 0
