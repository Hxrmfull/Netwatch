"""Разметка Rich Messages (Bot API 10.1+): таблицы, заголовки, сворачиваемые блоки,
кнопки внутри сообщения, время в часовом поясе получателя, картинки.

Здесь только построение HTML; отправка — tg.send_rich / tg.edit_rich.
Справка: core.telegram.org/bots/api#rich-message-formatting-options
Лимиты: 32768 символов, 500 блоков, 16 уровней вложенности, 50 медиа, 20 столбцов.
"""
import html as _html
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

MAX_RICH = 32000


def e(s: Any) -> str:
    """Экранирование: Telegram понимает только &lt; &gt; &amp; &quot; и ещё несколько именованных сущностей."""
    return _html.escape(str(s if s is not None else ""), quote=True).replace("&#x27;", "&#39;")


def h(level: int, text: str) -> str:
    return f"<h{level}>{text}</h{level}>"


def p(text: str) -> str:
    return f"<p>{text}</p>"


def footer(text: str) -> str:
    return f"<footer>{text}</footer>"


def hr() -> str:
    return "<hr/>"


def code(text: Any) -> str:
    return f"<code>{e(text)}</code>"


def tg_time(unix: Optional[float], fmt: str = "r", fallback: str = "") -> str:
    """Время в часовом поясе и языке получателя. fmt: r — «5 минут назад», d/D — дата, t — время."""
    if not unix or unix <= 0:
        return e(fallback or "—")
    unix = int(unix // 1000 if unix > 10 ** 12 else unix)
    # Текст внутри тега видят только старые клиенты; новые показывают время по format.
    shown = time.strftime("%d.%m.%Y %H:%M", time.localtime(unix))
    return f'<tg-time unix="{unix}" format="{fmt}">{e(shown)}</tg-time>'


def table(rows: Sequence[Sequence[str]], header: Optional[Sequence[str]] = None, caption: str = "",
          bordered: bool = False, striped: bool = True, compact: bool = True) -> str:
    """Ячейки — уже готовый inline-HTML (экранируйте сами через e())."""
    attrs = " ".join(a for a, on in (("bordered", bordered), ("striped", striped), ("compact", compact)) if on)
    out = [f"<table{(' ' + attrs) if attrs else ''}>"]
    if caption:
        out.append(f"<caption>{caption}</caption>")
    if header:
        # <th> по умолчанию по центру, а данные — по левому краю: выравниваем заголовок как данные (align у ячеек
        # поддерживается: left/center/right, см. RichBlockTableCell в Bot API)
        out.append("<tr>" + "".join(f'<th align="left">{c}</th>' for c in header) + "</tr>")
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>")
    out.append("</table>")
    return "".join(out)


def kv_table(pairs: Iterable[Sequence[str]]) -> str:
    """Таблица «параметр — значение» без заголовка."""
    return table([(f"<b>{k}</b>", v) for k, v in pairs], striped=True, compact=True)


def details(summary: str, inner: str, open_: bool = False) -> str:
    return f"<details{' open' if open_ else ''}><summary>{summary}</summary>{inner}</details>"


def ul(items: Iterable[str]) -> str:
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def ol(items: Iterable[str]) -> str:
    return "<ol>" + "".join(f"<li>{i}</li>" for i in items) + "</ol>"


def checklist(items: Iterable[tuple]) -> str:
    """[(текст, отмечено)] — список с галочками."""
    return "<ul>" + "".join(f"<li><input type=\"checkbox\"{' checked' if ok else ''}>{t}</li>" for t, ok in items) + "</ul>"


def button(label: str, kind: str = "callback_data", style: str = "", **attrs: str) -> str:
    """kind: callback_data (data=…), url (url=…), copy_text (text=…), disabled."""
    a = [f'type="{kind}"']
    if style:
        a.append(f'style="{style}"')
    for k, v in attrs.items():
        a.append(f'{k}="{e(v)}"')
    return f"<tg-button {' '.join(a)}>{e(label)}</tg-button>"


def button_row(buttons: Iterable[str], align: str = "") -> str:
    attr = f' align="{align}"' if align else ""
    return f"<tg-button-row{attr}>" + "".join(buttons) + "</tg-button-row>"


def image(media_id: str, caption: str = "") -> str:
    img = f'<img src="tg://photo?id={media_id}"/>'
    return f"<figure>{img}<figcaption>{caption}</figcaption></figure>" if caption else img


def ok_mark(ok: Optional[bool]) -> str:
    return "▫️" if ok is None else ("✅" if ok else "❌")


def ikb(rows: List[List[Dict[str, Any]]]) -> List[List[Dict[str, Any]]]:
    """Обычная inline-клавиатура (под сообщением). Кнопкам можно задать style: danger/success/primary."""
    return rows


def kbtn(text: str, data: str = "", style: str = "", copy: str = "", url: str = "") -> Dict[str, Any]:
    b: Dict[str, Any] = {"text": text}
    if copy:
        b["copy_text"] = {"text": copy[:256]}
    elif url:
        b["url"] = url
    else:
        assert len(data.encode()) <= 64, data
        b["callback_data"] = data
    if style:
        b["style"] = style
    return b
