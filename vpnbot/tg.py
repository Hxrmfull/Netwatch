"""Минимальный клиент Telegram Bot API на urllib.

Токен присутствует только в URL запроса и никогда не попадает в исключения
и логи: все ошибки транспорта переупаковываются в TelegramError без URL.
"""
import json
import logging
import secrets
import socket
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

log = logging.getLogger("vpnbot.tg")


class TelegramError(Exception):
    def __init__(self, code: int, description: str, retry_after: Optional[int] = None):
        super().__init__(f"{code}: {description}")
        self.code = code
        self.description = description
        self.retry_after = retry_after


class Telegram:
    def __init__(self, token: str, api_base: str = "https://api.telegram.org", proxy: str = ""):
        self._base = f"{api_base}/bot{token}/"
        # Системный прокси игнорируем: бот ходит напрямую или через явно заданный (config.telegram_proxy —
        # локальный вход Xray на RU, откуда Telegram напрямую закрыт).
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))

    # --- транспорт -------------------------------------------------------

    def call(self, method: str, params: Optional[Dict[str, Any]] = None,
             files: Optional[Dict[str, tuple]] = None, timeout: float = 30) -> Any:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        if files:
            body, ctype = _multipart(params, files)
        else:
            body, ctype = json.dumps(params).encode("utf-8"), "application/json"
        req = urllib.request.Request(self._base + method, data=body,
                                     headers={"Content-Type": ctype}, method="POST")
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                data = json.loads(e.read().decode("utf-8"))
            except Exception:
                raise TelegramError(e.code, "HTTP error") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise TelegramError(0, f"network: {type(reason).__name__}") from None
        if not data.get("ok"):
            params_ = data.get("parameters") or {}
            raise TelegramError(int(data.get("error_code", 0)), str(data.get("description", "")),
                                params_.get("retry_after"))
        return data.get("result")

    # --- удобные обёртки -------------------------------------------------

    def get_me(self) -> Dict[str, Any]:
        return self.call("getMe")

    def get_updates(self, offset: int, timeout: int) -> List[Dict[str, Any]]:
        return self.call("getUpdates", {"offset": offset, "timeout": timeout,
                                        "allowed_updates": ["message", "callback_query", "widget_query"]},
                         timeout=timeout + 15)

    def send(self, chat_id: int, text: str, kb: Optional[list] = None, silent: bool = False) -> Dict[str, Any]:
        return self.call("sendMessage", {
            "chat_id": chat_id, "text": text, "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
            "reply_markup": {"inline_keyboard": kb} if kb else None,
            "disable_notification": True if silent else None,
        })

    def edit(self, chat_id: int, message_id: int, text: str, kb: Optional[list] = None) -> Any:
        return self.call("editMessageText", {
            "chat_id": chat_id, "message_id": message_id, "text": text, "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
            "reply_markup": {"inline_keyboard": kb} if kb else None,
        })

    def answer(self, callback_id: str, text: Optional[str] = None, alert: bool = False) -> Any:
        return self.call("answerCallbackQuery", {"callback_query_id": callback_id,
                                                 "text": text, "show_alert": alert or None})

    def send_photo(self, chat_id: int, png: bytes, caption: Optional[str] = None,
                   kb: Optional[list] = None, silent: bool = False) -> Any:
        params = {"chat_id": chat_id, "caption": caption, "parse_mode": "HTML" if caption else None,
                  "disable_notification": "true" if silent else None}
        if kb:
            params["reply_markup"] = json.dumps({"inline_keyboard": kb})
        return self.call("sendPhoto", params, files={"photo": ("qr.png", png, "image/png")})

    def send_rich(self, chat_id: int, html: str, kb: Optional[list] = None,
                  media: Optional[Dict[str, bytes]] = None, silent: bool = False) -> Dict[str, Any]:
        """sendRichMessage (Bot API 10.1+). media: {id: png} — картинки для <img src="tg://photo?id=…">."""
        rich: Dict[str, Any] = {"html": html}
        files = None
        if media:
            rich["media"] = [{"id": mid, "media": {"type": "photo", "media": f"attach://{mid}"}} for mid in media]
            files = {mid: (f"{mid}.png", data, "image/png") for mid, data in media.items()}
        params: Dict[str, Any] = {"chat_id": chat_id, "rich_message": rich,
                                  "reply_markup": {"inline_keyboard": kb} if kb else None,
                                  "disable_notification": True if silent else None}
        return self.call("sendRichMessage", params, files=files)

    def edit_rich(self, chat_id: int, message_id: int, html: str, kb: Optional[list] = None,
                  media: Optional[Dict[str, bytes]] = None) -> Any:
        """editMessageText с rich_message; картинки (QR) загружаются тем же запросом (multipart)."""
        rich: Dict[str, Any] = {"html": html}
        files = None
        if media:
            rich["media"] = [{"id": mid, "media": {"type": "photo", "media": f"attach://{mid}"}} for mid in media]
            files = {mid: (f"{mid}.png", data, "image/png") for mid, data in media.items()}
        return self.call("editMessageText", {
            "chat_id": chat_id, "message_id": message_id, "rich_message": rich,
            "reply_markup": {"inline_keyboard": kb} if kb else None,
        }, files=files)

    # --- виджеты (Bot API 10.4) -------------------------------------------

    def send_widget(self, chat_id: int, html: str, caption: str, chat_data: str = "", kb: Optional[list] = None,
                    shared: bool = False, silent: bool = False) -> Dict[str, Any]:
        """sendWidget: HTML виджета (≤ 4096 байт после zlib); shared=True — общий шаблон, его widget.id
        потом передаётся в send_shared_widget без повторной отправки HTML."""
        return self.call("sendWidget", {
            "chat_id": chat_id, "html": html, "caption": caption or None, "parse_mode": "HTML" if caption else None,
            "chat_data": chat_data or None, "allow_queries": True, "is_shared": True if shared else None,
            "reply_markup": {"inline_keyboard": kb} if kb else None,
            "disable_notification": True if silent else None,
        })

    def send_shared_widget(self, chat_id: int, widget_id: str, caption: str, chat_data: str = "",
                           kb: Optional[list] = None, silent: bool = False) -> Dict[str, Any]:
        return self.call("sendSharedWidget", {
            "chat_id": chat_id, "widget_id": widget_id, "caption": caption or None,
            "parse_mode": "HTML" if caption else None,
            "chat_data": chat_data or None,
            "reply_markup": {"inline_keyboard": kb} if kb else None,
            "disable_notification": True if silent else None,
        })

    def edit_widget_data(self, chat_id: int, message_id: int, chat_data: str) -> Any:
        """editMessageWidgetData; «message is not modified» — тоже успех."""
        try:
            return self.call("editMessageWidgetData", {"chat_id": chat_id, "message_id": message_id,
                                                       "chat_data": chat_data})
        except TelegramError as e:
            if "not modified" in e.description:
                return True
            raise

    def edit_caption(self, chat_id: int, message_id: int, caption: str, kb: Optional[list] = None) -> Any:
        return self.call("editMessageCaption", {
            "chat_id": chat_id, "message_id": message_id, "caption": caption, "parse_mode": "HTML",
            "reply_markup": {"inline_keyboard": kb} if kb else None,
        })

    def answer_widget(self, query_id: str, data: str) -> Any:
        return self.call("answerWidgetQuery", {"widget_query_id": query_id, "data": data}, timeout=10)

    def send_document(self, chat_id: int, filename: str, data: bytes, caption: Optional[str] = None,
                      kb: Optional[list] = None) -> Any:
        params: Dict[str, Any] = {"chat_id": chat_id, "caption": caption, "parse_mode": "HTML" if caption else None,
                                  "protect_content": "true"}
        if kb:
            params["reply_markup"] = json.dumps({"inline_keyboard": kb})
        return self.call("sendDocument", params, files={"document": (filename, data, "application/octet-stream")},
                         timeout=120)

    def delete(self, chat_id: int, message_id: int) -> Any:
        return self.call("deleteMessage", {"chat_id": chat_id, "message_id": message_id})

    def copy(self, chat_id: int, from_chat_id: int, message_id: int, silent: bool = False) -> Any:
        return self.call("copyMessage", {"chat_id": chat_id, "from_chat_id": from_chat_id,
                                         "message_id": message_id,
                                         "disable_notification": True if silent else None})


def _multipart(params: Dict[str, Any], files: Dict[str, tuple]):
    boundary = "----vpnbot" + secrets.token_hex(12)
    parts = []
    for k, v in params.items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v)
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8"))
    for field_name, (filename, content, ctype) in files.items():
        parts.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; "
                      f"filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n").encode("utf-8"))
        parts.append(content)
        parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"
