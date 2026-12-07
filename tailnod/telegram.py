"""Minimal Telegram Bot API client. The token never appears in errors, logs or repr()."""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API_BASE = "https://api.telegram.org"
SEND_TIMEOUT = 8.0  # per attempt; two attempts must finish inside the client's request timeout
UNSENT_RETRY_DELAY = 1.0
MAX_TEXT = 4096


class TelegramError(Exception):
    def __init__(self, method: str, status: int | None, description: str, retry_after: int | None = None):
        self.method = method
        self.status = status
        self.description = description
        self.retry_after = retry_after
        super().__init__(f"telegram {method} failed ({status}): {description}")

    @property
    def conflict(self) -> bool:
        return self.status == 409


def _encode(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return str(value)


class Bot:
    def __init__(self, token: str, api_base: str = API_BASE):
        if not token or ":" not in token or any(c.isspace() for c in token):
            raise ValueError("invalid bot token format")
        self._token = token
        self._api_base = api_base.rstrip("/")
        # Never pick up proxy settings from the environment.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __repr__(self) -> str:
        return "Bot(<redacted>)"

    def _describe(self, e: Exception) -> str:
        """The error type plus, for network errors, the underlying cause (DNS, reset, TLS...).

        Exception text can embed the request URL, which contains the token: it is
        redacted, and only the cause of a URLError (a socket or TLS error, not the
        URL) is ever included.
        """
        name = type(e).__name__
        reason = getattr(e, "reason", None) if isinstance(e, urllib.error.URLError) else None
        if reason is None:
            return name
        detail = f"{type(reason).__name__}: {reason}" if isinstance(reason, BaseException) else str(reason)
        return f"{name}({detail.replace(self._token, '<token>')[:160]})"

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 35.0,
             retry_unsent: bool = False) -> Any:
        body = {k: _encode(v) for k, v in (params or {}).items() if v is not None}
        data = urllib.parse.urlencode(body).encode()
        req = urllib.request.Request(f"{self._api_base}/bot{self._token}/{method}", data=data)
        try:
            try:
                resp = self._opener.open(req, timeout=timeout)
            except urllib.error.URLError as e:
                # urllib raises URLError (not HTTPError) only while resolving, connecting,
                # handshaking or sending the request, so Telegram never acted on it and
                # one retry cannot post a duplicate message.
                if not retry_unsent or isinstance(e, urllib.error.HTTPError):
                    raise
                time.sleep(UNSENT_RETRY_DELAY)
                resp = self._opener.open(req, timeout=timeout)
            with resp:
                payload = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            desc, retry_after = "", None
            try:
                err = json.loads(e.read())
                desc = str(err.get("description", ""))
                retry_after = (err.get("parameters") or {}).get("retry_after")
            except Exception:
                pass
            raise TelegramError(method, e.code, desc, retry_after) from None
        except (urllib.error.URLError, http.client.HTTPException, json.JSONDecodeError, TimeoutError, OSError, ValueError) as e:
            raise TelegramError(method, None, self._describe(e)) from None
        if not isinstance(payload, dict) or not payload.get("ok"):
            p = payload if isinstance(payload, dict) else {}
            raise TelegramError(
                method,
                p.get("error_code"),
                str(p.get("description", "malformed response")),
                (p.get("parameters") or {}).get("retry_after"),
            )
        return payload.get("result")

    # Convenience wrappers -------------------------------------------------

    def send(self, chat_id: int, text: str, buttons: list[list[dict]] | None = None, reply_to: int | None = None) -> dict:
        params: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        if buttons:
            params["reply_markup"] = {"inline_keyboard": buttons}
        if reply_to:
            params["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
        return self.call("sendMessage", params, timeout=SEND_TIMEOUT, retry_unsent=True)

    def edit(self, chat_id: int, message_id: int, text: str, buttons: list[list[dict]] | None = None) -> None:
        """Edit a message; falls back to a reply when the message can no longer be edited."""
        params: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
            "reply_markup": {"inline_keyboard": buttons or []},
        }
        try:
            self.call("editMessageText", params)
        except TelegramError as e:
            if "message is not modified" in e.description:
                return
            if e.status == 400 and ("can't be edited" in e.description or "message to edit not found" in e.description):
                self.send(chat_id, text, buttons, reply_to=message_id)
                return
            raise

    def set_commands(self, commands: list[tuple[str, str]], chat_id: int) -> None:
        """Show these commands in the menu of one private chat only (BotCommandScopeChat)."""
        self.call("setMyCommands", {
            "commands": [{"command": name, "description": desc} for name, desc in commands],
            "scope": {"type": "chat", "chat_id": chat_id},
        }, timeout=10)

    def answer_callback(self, callback_id: str, text: str = "", alert: bool = False) -> None:
        self.call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190], "show_alert": alert}, timeout=10)

    def get_updates(self, offset: int | None, timeout: int = 25) -> list[dict]:
        result = self.call(
            "getUpdates",
            {"offset": offset, "timeout": timeout, "allowed_updates": ["callback_query", "message"]},
            timeout=timeout + 10,
        )
        return result if isinstance(result, list) else []
