"""HTML-виджеты Bot API 10.4: шаблоны и данные для них.

Шаблон — один файл без подстановок: данные приходят в виджет только через chat_data (при отправке и правке)
и ответом на widget_query, поэтому в HTML нечего экранировать. Общий виджет (is_shared) отправляется один раз,
его widget_id хранится в kv вместе с хэшем шаблона: сменился шаблон — отправляется новый общий.
"""
import hashlib
import json
import os
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..util import _to_seconds, client_usage, esc

HERE = os.path.dirname(os.path.abspath(__file__))
ZLIB_LIMIT = 4096
DATA_LIMIT = 1024
CAPTION_LIMIT = 1024
KEEP = ("dy",)  # виджеты-оповещения (сводка): переход с них на другой экран их не удаляет


def template(kind: str) -> str:
    with open(os.path.join(HERE, f"{kind}.html"), encoding="utf-8") as f:
        return f.read()


def template_hash(html: str) -> str:
    return hashlib.sha256(html.encode("utf-8")).hexdigest()[:16]


def packed_size(html: str) -> int:
    """Размер так, как его считает сервер: zlib с максимальным сжатием."""
    return len(zlib.compress(html.encode("utf-8"), 9))


def pack(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def fits(obj: Any) -> bool:
    return len(pack(obj).encode("utf-8")) <= DATA_LIMIT


def enabled(cfg: Any, store: Any, uid: int) -> bool:
    """Виджеты этому человеку: разрешены конфигом (admin / all) и не выключены им в настройках."""
    allowed = cfg.widgets == "all" or (cfg.widgets == "admin" and uid in cfg.admin_ids)
    return allowed and store.get(f"ui:widget:{uid}", "") != "0"


def post(tg: Any, store: Any, uid: int, kind: str, data: str, kb: Optional[list], caption: str = "",
         silent: bool = False) -> Optional[Dict[str, Any]]:
    """Новое сообщение-виджет. kind — «шаблон[:ключ]» (cl:edge:5 — карточка клиента 5 на панели edge): по нему бот потом
    понимает, на что отвечать. Общий шаблон шлётся по widget_id; нет его или шаблон сменился — HTML целиком
    с is_shared, новый id запоминается. 403 (бот заблокирован) — None."""
    name = kind.split(":", 1)[0]
    html = template(name)
    h = template_hash(html)
    wid = store.get(f"wg:{name}:id", "") if store.get(f"wg:{name}:hash", "") == h else ""
    msg = None
    if wid:
        try:
            msg = tg.send_shared_widget(uid, wid, caption, data, kb, silent=silent)
        except Exception as e:  # TelegramError: id устарел — шлём шаблон заново
            if getattr(e, "code", 0) == 403:
                return None
    if not msg:
        msg = tg.send_widget(uid, html, caption, data, kb, shared=True, silent=silent)
        new_id = str((msg.get("widget") or {}).get("id") or "")
        if new_id:
            store.put(f"wg:{name}:id", new_id)
            store.put(f"wg:{name}:hash", h)
    store.add_widget(uid, int(msg["message_id"]), kind)
    return msg


def show(tg: Any, store: Any, uid: int, mid: Optional[int], kind: str, data: str, kb: Optional[list],
         caption: str = "") -> None:
    """Экран-виджет на месте: тот же виджет — правятся данные и кнопки; иначе новое сообщение, а старый экран
    удаляется (текст в виджет и обратно не превращается)."""
    if mid and store.widget_kind(uid, mid) == kind:
        tg.edit_widget_data(uid, mid, data)
        try:
            tg.edit_caption(uid, mid, caption, kb)
        except Exception as e:
            if "not modified" not in str(getattr(e, "description", "")):
                raise
        return
    post(tg, store, uid, kind, data, kb, caption)
    if mid and store.widget_kind(uid, mid) not in KEEP:
        store.drop_widget(uid, mid)
        try:
            tg.delete(uid, mid)
        except Exception:
            pass


def _client(title: str, c: Dict[str, Any], last: Optional[int], sub: Optional[str]) -> Dict[str, Any]:
    t = c.get("traffic") or {}
    d: Dict[str, Any] = {
        "t": title[:24],
        "on": 1 if c.get("enable", True) else 0,
        "u": int(t.get("up") or 0) + int(t.get("down") or 0),
        "l": int(c.get("totalGB") or t.get("total") or 0),
        "e": int(c.get("expiryTime") or t.get("expiryTime") or 0),
        "o": _to_seconds(last),
    }
    if sub:
        d["s"] = sub
    return d


def sub_data(clients: Sequence[Tuple[str, Optional[Dict[str, Any]], Optional[int], Optional[str]]]) -> str:
    """chat_data «Моей подписки»: [(подпись, клиент|None, последнее подключение, ссылка подписки)].
    Если не влезает в 1024 байта — сначала теряются ссылки подписки у последних клиентов, потом сами клиенты."""
    items: List[Dict[str, Any]] = [_client(t, c, last, sub) for t, c, last, sub in clients if c]
    while True:
        s = json.dumps({"c": items}, ensure_ascii=False, separators=(",", ":"))
        if len(s.encode("utf-8")) <= DATA_LIMIT:
            return s
        with_link = [x for x in items if "s" in x]
        if with_link:
            with_link[-1].pop("s")
        else:
            items.pop()


def sub_caption(clients: Sequence[Tuple[str, Optional[Dict[str, Any]], Optional[int], Optional[str]]],
                now: float) -> str:
    """Подпись под виджетом — главное и без виджета (старые приложения показывают только её)."""
    lines = ["🛡 <b>Ваш VPN</b>"]
    for title, c, _, _ in clients:
        name = f"<b>{esc(title)}</b>: " if title else ""
        if not c:
            lines.append(f"{name}не найдено — напишите администратору.")
            continue
        u = client_usage(c, now)
        state = "включено" if c.get("enable", True) else "⛔ выключено"
        traffic = f"{u['used']} из {u['total']}" if c.get("totalGB") else f"{u['used']} · без лимита"
        lines.append(f"{name}{state} · {traffic} · {u['expiry']}")
    text = "\n".join(lines)
    return text if len(text) <= CAPTION_LIMIT else text[:CAPTION_LIMIT - 1] + "…"
