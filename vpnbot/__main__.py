"""Запуск: python3 -m vpnbot -c /etc/vpnbot/config.json [--check]"""
import argparse
import logging
import os
import socket
import sys

from . import __version__
from .bot import VpnBot
from .monitor import Monitor
from .netwatch_receiver import start_receiver
from .agentrx import AgentReceiver
from .config import ConfigError, load
from .panel import Panel, PanelError
from .store import Store
from .tg import Telegram, TelegramError


def prefer_ipv4() -> None:
    """Пробует IPv4 раньше IPv6, чтобы сбой одного семейства не задерживал рабочее подключение."""
    orig = socket.getaddrinfo

    def v4_first(*args, **kwargs):
        return sorted(orig(*args, **kwargs), key=lambda r: r[0] != socket.AF_INET)

    socket.getaddrinfo = v4_first


def main() -> int:
    ap = argparse.ArgumentParser(prog="vpnbot")
    ap.add_argument("-c", "--config", default="/etc/vpnbot/config.json")
    ap.add_argument("--check", action="store_true",
                    help="проверить конфиг, доступ к панелям и к Telegram, затем выйти")
    ap.add_argument("--rich-demo", action="store_true",
                    help="прислать админу три экрана в виде Rich Messages (проверка вида)")
    ap.add_argument("--monitor-once", action="store_true",
                    help="выполнить все проверки мониторинга один раз и напечатать результат (без тревог)")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        cfg = load(args.config)
    except ConfigError as e:
        print(f"config: {e}", file=sys.stderr)
        return 2
    if cfg.prefer_ipv4:
        prefer_ipv4()

    panels = {k: Panel(p) for k, p in cfg.panels.items()}
    tg = Telegram(cfg.bot_token, proxy=cfg.telegram_proxy)

    if args.check:
        ok = True
        try:
            me = tg.get_me()
            print(f"telegram: OK, бот @{me.get('username')}")
        except TelegramError as e:
            print(f"telegram: ОШИБКА {e}")
            ok = False
        for k in cfg.panel_order:
            p = panels[k]
            try:
                n = len(p.clients(force=True))
                st = p.status()
                sub = "задан" if (p.settings().get("subURI")) else "НЕ задан"
                print(f"панель {p.title}: OK, клиентов {n}, xray {(st.get('xray') or {}).get('version')}, "
                      f"subURI {sub}")
            except PanelError as e:
                print(f"панель {p.title}: ОШИБКА {e}")
                ok = False
        print(f"vpnbot {__version__}: {'всё в порядке' if ok else 'есть ошибки'}")
        return 0 if ok else 1

    if args.rich_demo:
        from . import demo
        return demo.run(cfg, tg)

    if args.monitor_once:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            mon = Monitor(cfg, tg, {k: Panel(p) for k, p in cfg.panels.items()}, Store(os.path.join(td, "m.db")))
            cyc = mon.run_once(force=True)
            for r in cyc.results:
                print(f"{'OK ' if r.ok else 'BAD'} {r.title}" + (f" — {r.detail}" if r.detail else ""))
            cas = cyc.snapshot.get("cascade") or {}
            if cas:
                print(f"активный канал каскада: {cas.get('active')}")
            if cfg.monitor.mtproxy and not cfg.monitor.mtproxy_secret:
                print("секрет MTProxy не найден — рукопожатия пропущены")
        return 0

    os.makedirs(os.path.dirname(cfg.db_path) or ".", exist_ok=True)
    store = Store(cfg.db_path)
    if not cfg.ha.enabled:
        start_receiver(cfg)
    if cfg.monitor.enabled:
        Monitor(cfg, Telegram(cfg.bot_token, proxy=cfg.telegram_proxy), {k: Panel(p) for k, p in cfg.panels.items()},
                Store(cfg.db_path, thread_owned_elsewhere=True)).thread()
    if cfg.agent.enabled:
        AgentReceiver(cfg.agent.listen, cfg.agent.token, Store(cfg.db_path, thread_owned_elsewhere=True)).serve()
    VpnBot(cfg, tg, panels, store).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
