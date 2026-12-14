"""Форматирование и QR-коды."""
import html
import subprocess
import time
from typing import Any, Dict, Optional


def esc(s: Any) -> str:
    return html.escape(str(s if s is not None else ""), quote=False)


def human_bytes(n: Optional[int]) -> str:
    n = int(n or 0)
    units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    v = float(n)
    for u in units:
        if v < 1024 or u == units[-1]:
            return f"{v:.0f} {u}" if u in ("Б", "КБ") else f"{v:.2f} {u}"
        v /= 1024
    return f"{n} Б"


def _to_seconds(ts: Optional[int]) -> int:
    ts = int(ts or 0)
    return ts // 1000 if ts > 10**12 else ts


def fmt_date(ts_ms: Optional[int]) -> str:
    sec = _to_seconds(ts_ms)
    return time.strftime("%d.%m.%Y", time.localtime(sec)) if sec > 0 else "—"


def fmt_ago(ts: Optional[int], now: Optional[float] = None) -> str:
    sec = _to_seconds(ts)
    if sec <= 0:
        return "никогда"
    d = int((now or time.time()) - sec)
    if d < 120:
        return "только что"
    if d < 3600:
        return f"{d // 60} мин назад"
    if d < 86400 * 2:
        return f"{d // 3600} ч назад"
    return f"{d // 86400} дн назад"


def client_usage(c: Dict[str, Any], now: Optional[float] = None) -> Dict[str, str]:
    t = c.get("traffic") or {}
    used = int(t.get("up") or 0) + int(t.get("down") or 0)
    total = int(c.get("totalGB") or t.get("total") or 0)
    exp = int(c.get("expiryTime") or t.get("expiryTime") or 0)
    now = now or time.time()
    if exp > 0:
        left_days = (exp / 1000 - now) / 86400
        expiry = f"до {fmt_date(exp)}" + (" (истёк)" if left_days < 0 else f" (осталось {int(left_days)} дн)")
    elif exp < 0:
        expiry = f"{abs(exp) // 86400000} дн с первого подключения"
    else:
        expiry = "бессрочно"
    return {
        "used": human_bytes(used),
        "total": human_bytes(total) if total > 0 else "без лимита",
        "expiry": expiry,
    }


def display_name(user: Optional[Dict[str, Any]], tg_id: int) -> str:
    if not user:
        return f"id {tg_id}"
    parts = []
    if user.get("first_name"):
        parts.append(esc(user["first_name"]))
    if user.get("username"):
        parts.append("@" + esc(user["username"]))
    parts.append(f"<code>{tg_id}</code>")
    return " ".join(parts)


def link_title(link: str) -> str:
    """Короткое имя ссылки: фрагмент после # или протокол."""
    import urllib.parse
    if "#" in link:
        return urllib.parse.unquote(link.rsplit("#", 1)[1])[:60] or link.split("://", 1)[0]
    if link.startswith("vpn://"):
        return "AmneziaWG"
    return link.split("://", 1)[0]


def client_name(c: Optional[Dict[str, Any]], email: str = "") -> str:
    """Имя клиента для админа: первая строка комментария из панели, без него — email.
    (email скоро станут случайными строками, понятное имя — в комментарии.)"""
    name = str((c or {}).get("comment") or "").strip().split("\n")[0].strip()
    return name[:40] or email or str((c or {}).get("email") or "")


def hide_names(title: str, names) -> str:
    """Убрать из названия ссылки имена клиентов (панель вставляет email в примечание по «модели примечания»)."""
    import re
    for n in names:
        if n:
            title = title.replace(n, "")
    title = re.sub(r"([-_|·])\1+", r"\1", title).strip(" -_|·")
    return title


def rename_link(link: str, names) -> str:
    """Ссылка с названием (после #) без имён клиентов. На подключение название не влияет.
    vpn:// (AmneziaWG) — без изменений: название внутри закодированного конфига."""
    import urllib.parse
    if "#" not in link or link.startswith("vpn://"):
        return link
    base, frag = link.rsplit("#", 1)
    new = hide_names(urllib.parse.unquote(frag), names) or link.split("://", 1)[0]
    return base + "#" + urllib.parse.quote(new, safe="")


class QrError(Exception):
    pass


def qr_png(text: str) -> bytes:
    # Текст передаётся через stdin, чтобы ссылка не светилась в списке процессов.
    try:
        r = subprocess.run(["qrencode", "-o", "-", "-t", "PNG", "-s", "6", "-m", "2", "-l", "L"],
                           input=text.encode("utf-8"), capture_output=True, timeout=10)
    except FileNotFoundError:
        raise QrError("qrencode не установлен") from None
    except subprocess.TimeoutExpired:
        raise QrError("qrencode не ответил") from None
    if r.returncode != 0 or not r.stdout:
        raise QrError("ссылка слишком длинная для QR")
    return r.stdout
