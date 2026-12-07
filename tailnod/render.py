"""Render requests and enrollments as Telegram HTML. Everything untrusted is made visible and escaped."""

from __future__ import annotations

import html
import json
import shlex
import time
import unicodedata

MAX_RENDERED = 3500  # leave room under Telegram's 4096 for status edits

_STATUS = {
    "pending": "⏳ Waiting for approval",
    "approved": "✅ Approved, waiting for the host to start",
    "running": "▶️ Approved, running",
    "rejected": "⛔ Rejected",
    "cancelled": "↩️ Cancelled on the host",
    "expired": "⌛ Expired",
    "abandoned": "❔ Started, no result reported",
    "failed": "⚠️ Failed",
}


def visible(text: str) -> str:
    """Make control, format (bidi, zero-width), separator and unassigned characters visible."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "\\":
            out.append("\\\\")
        elif cat in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            cp = ord(ch)
            out.append(f"\\x{cp:02x}" if cp < 0x100 else f"\\u{cp:04x}" if cp < 0x10000 else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def esc(text: str) -> str:
    return html.escape(visible(text), quote=False)


def command_line(argv: list[str]) -> str:
    return shlex.join(visible(a) for a in argv)


def _clock(ts: int) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def request_text(row) -> str:
    argv = json.loads(row["argv"])
    warnings = json.loads(row["warnings"])
    lines = [
        f"🔐 <b>sudo</b> on <b>{esc(row['host'])}</b> as <b>{esc(row['user'])}</b>",
        f"<pre>{html.escape(command_line(argv), quote=False)}</pre>",
    ]
    if row["real_path"] and row["real_path"] != argv[0]:
        lines.append(f"↪ runs <code>{esc(row['real_path'])}</code>")
    lines.append(f"📁 <code>{esc(row['cwd'])}</code>")
    if row["reason"]:
        lines.append(f"💬 {esc(row['reason'])}")
    for w in warnings:
        lines.append(f"⚠️ {esc(w)}")
    status = row["status"]
    if status == "pending":
        lines.append(f"⏳ expires {_clock(row['expires_at'])} · <code>{row['id'][:8]}</code>")
    elif status == "done":
        code = row["exit_code"]
        lines.append(("✅" if code == 0 else "❌") + f" Finished, exit {code}")
    else:
        lines.append(_STATUS.get(status, esc(status)))
    if row["decided_by"] and status not in ("pending", "expired", "cancelled"):
        lines.append(f"<i>{esc(row['decided_by'])} at {_clock(row['decided_at'])}</i>")
    return "\n".join(lines)


def request_buttons(row) -> list[list[dict]] | None:
    if row["status"] != "pending":
        return None
    return [[
        {"text": "✅ Approve", "callback_data": f"a:{row['id']}"},
        {"text": "⛔ Reject", "callback_data": f"r:{row['id']}"},
    ]]


def enrollment_text(row) -> str:
    tags = json.loads(row["tags"])
    who = ", ".join(tags) if tags else row["owner"]
    head = f"🆕 Enroll host <b>{esc(row['name'].split('.', 1)[0])}</b>"
    lines = [head, f"<code>{esc(row['name'])}</code>", f"owner: {esc(who)}" + (f" · {esc(row['os'])}" if row["os"] else "")]
    status = row["status"]
    lines.append({
        "pending": f"⏳ expires {_clock(row['expires_at'])}",
        "approved": "✅ Enrolled, waiting for the host to collect its token",
        "collected": "✅ Enrolled",
        "rejected": "⛔ Rejected",
        "expired": "⌛ Expired",
        "failed": "⚠️ Failed",
    }.get(status, esc(status)))
    return "\n".join(lines)


def enrollment_buttons(row) -> list[list[dict]] | None:
    if row["status"] != "pending":
        return None
    return [[
        {"text": "✅ Enroll", "callback_data": f"e:{row['enroll_id']}"},
        {"text": "⛔ Reject", "callback_data": f"x:{row['enroll_id']}"},
    ]]
