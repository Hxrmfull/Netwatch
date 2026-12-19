#!/usr/bin/env python3
"""Личные секреты Telegram WEB-прокси («слоты») для tproxy-server и официального MTProxy. Запуск от root.

    tproxy-slots init [--count 15]   # Создать мастер-ключ и слоты на выходном сервере
    tproxy-slots export-key          # Показать мастер-ключ для переноса на входной сервер
    tproxy-slots import              # Ввести мастер-ключ скрытым вводом и применить профили
    tproxy-slots status              # что включено (без секретов)
    tproxy-slots off N [N ...]       # отозвать ключи на каждом сервере пула
    tproxy-slots on N [N ...]        # вернуть по ошибке отозванные
    tproxy-slots legacy off|on       # старый общий секрет в relay
    tproxy-slots expand [--count 31] # №16+ через второй MTProxy (порт 2399)
    tproxy-slots apply               # пересобрать файлы и перезапустить то, что изменилось

Секрет слота N = HMAC-SHA256(мастер-ключ, "tproxy-slot-N")[:16]. Все серверы одного пула используют
один мастер-ключ. При отзыве профиль убирается из relay. У первого MTProxy 16 секретов, включая общий.
"""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple

try:
    import grp
except ImportError:  # Windows — только для тестов
    grp = None

MTPROXY_MAX_SECRETS = 16
MAX_SLOTS = MTPROXY_MAX_SECRETS - 1  # первый MTProxy: один секрет — старый общий, остальные 15 — слоты 1–15
MAX_TOTAL = MAX_SLOTS + MTPROXY_MAX_SECRETS  # второй MTProxy (2399): слоты 16–31; relay держит до 32 профилей
BACKEND2_PORT = 2399  # второй MTProxy либо вход действующего туннеля к нему
STATS2_PORT = 8889

P = {  # пути; в тестах подменяются через TPROXY_SLOTS_ROOT
    "key": "/root/tproxy/slots.key",
    "legacy": "/root/tproxy/legacy.secret",
    "state": "/etc/tproxy-server/slots.json",
    "profiles": "/etc/tproxy-server/profiles.json",
    "relay_config": "/etc/tproxy-server/config.json",
    "relay_bin": "/usr/local/bin/tproxy-server",
    "mtproxy_env": "/etc/mtproxy/mtproxy.env",
    "mtproxy_dropin": "/etc/systemd/system/mtproxy.service.d/slots.conf",
    "bot_secrets": "/etc/vpnbot/secrets",
    "bot_dropin": "/etc/systemd/system/vpnbot.service.d/proxy-slots.conf",
    "mtproxy_unit": "/etc/systemd/system/mtproxy.service",
    "mtproxy2_unit": "/etc/systemd/system/mtproxy2.service",
    "mtproxy2_env": "/etc/mtproxy/mtproxy2.env",
    "firewall": "/etc/tproxy-server/firewall.nft",
    "backup": "/root",
}
if os.environ.get("TPROXY_SLOTS_ROOT"):
    _r = os.environ["TPROXY_SLOTS_ROOT"]
    P = {k: _r + v for k, v in P.items()}

MTPROXY_DROPIN = """# tproxy-slots: остальные секреты MTProxy — в MTPROXY_EXTRA_ARGS (/etc/mtproxy/mtproxy.env)
[Service]
ExecStart=
ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u mtproxy -p 8888 -H 2398 -S ${MTPROXY_SECRET} $MTPROXY_EXTRA_ARGS $MTPROXY_NAT_ARGS --aes-pwd /etc/mtproxy/proxy-secret /etc/mtproxy/proxy-multi.conf -M ${MTPROXY_WORKERS} -C ${MTPROXY_MAX_CONNECTIONS}
"""
BOT_DROPIN = """# tproxy-slots: личные ключи прокси для бота
[Service]
LoadCredential=proxy_slots:/etc/vpnbot/secrets/proxy_slots
"""
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


# --- чистые функции (тесты) -------------------------------------------------

def slot_secret(key_hex: str, n: int) -> str:
    return hmac.new(bytes.fromhex(key_hex), f"tproxy-slot-{n}".encode(), hashlib.sha256).hexdigest()[:32]


def active_slots(state: Dict) -> List[int]:
    off = set(int(x) for x in state.get("off", []))
    return [n for n in range(1, int(state["count"]) + 1) if n not in off]


def build_profiles(key_hex: str, state: Dict, legacy_secret: str, template: Dict) -> Dict:
    """template — поля старого профиля default (backend, carrier_mode, limits…), кроме name/secret."""
    base = {k: v for k, v in template.items() if k not in ("name", "secret")}
    out = []
    if state.get("legacy", True):
        out.append(dict(base, name="default", secret=legacy_secret))
    for n in active_slots(state):
        prof = dict(base, name=f"slot{n:02d}", secret=slot_secret(key_hex, n))
        if n > MAX_SLOTS:
            prof["backend"] = str(base.get("backend", "127.0.0.1:2398")).rsplit(":", 1)[0] + f":{BACKEND2_PORT}"
        out.append(prof)
    if not out:
        raise SystemExit("нельзя выключить всё: в relay должен остаться хотя бы один профиль")
    return {"profiles": out}


def build_mtproxy_env(old_text: str, key_hex: str, state: Dict) -> str:
    """Все строки, кроме MTPROXY_EXTRA_ARGS, — как были; MTPROXY_SECRET (общий) не трогаем."""
    lines = [ln for ln in old_text.splitlines() if not ln.startswith("MTPROXY_EXTRA_ARGS=")]
    if not any(ln.startswith("MTPROXY_SECRET=") for ln in lines):
        raise SystemExit("в mtproxy.env нет MTPROXY_SECRET — это не та установка")
    slots = [n for n in active_slots(state) if n <= MAX_SLOTS]
    if 1 + len(slots) > MTPROXY_MAX_SECRETS:
        raise SystemExit(f"MTProxy принимает не больше {MTPROXY_MAX_SECRETS} секретов")
    args = " ".join(f"-S {slot_secret(key_hex, n)}" for n in slots)
    lines.append(f'MTPROXY_EXTRA_ARGS="{args}"')
    return "\n".join(lines) + "\n"


def build_mtproxy2_env(base_env: str, key_hex: str, state: Dict) -> str:
    """Второй MTProxy: слоты 16..count. Все, включая отозванные: без секретов MTProxy пускал бы кого угодно,
    а отзыв и так держит relay (без профиля ссылка дальше сайта не проходит)."""
    nums = list(range(MAX_SLOTS + 1, int(state["count"]) + 1))
    if not nums:
        raise SystemExit("второй MTProxy нужен только при count > 15")
    lines = [ln for ln in base_env.splitlines() if not ln.startswith(("MTPROXY_SECRET=", "MTPROXY_EXTRA_ARGS="))]
    lines.append(f"MTPROXY_SECRET={slot_secret(key_hex, nums[0])}")
    lines.append('MTPROXY_EXTRA_ARGS="' + " ".join(f"-S {slot_secret(key_hex, n)}" for n in nums[1:]) + '"')
    return "\n".join(lines) + "\n"


def build_mtproxy2_unit(unit: str) -> str:
    """Юнит второго MTProxy из юнита первого: свой env, порты 2399/8889; PartOf — перезапускается вместе
    с первым (его перезапускает обновление списка серверов Telegram, refresh-mtproxy-config)."""
    out = []
    for ln in unit.splitlines():
        if ln.startswith("Description="):
            ln += " (ключи 16+)"
        elif ln.startswith("EnvironmentFile="):
            ln = "EnvironmentFile=/etc/mtproxy/mtproxy2.env"
        elif ln.startswith("ExecStart="):
            ln = (f"ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u mtproxy -p {STATS2_PORT} -H {BACKEND2_PORT} "
                  f"-S ${{MTPROXY_SECRET}} $MTPROXY_EXTRA_ARGS $MTPROXY_NAT_ARGS --aes-pwd /etc/mtproxy/proxy-secret "
                  f"/etc/mtproxy/proxy-multi.conf -M ${{MTPROXY_WORKERS}} -C ${{MTPROXY_MAX_CONNECTIONS}}")
        out.append(ln)
        if ln.strip() == "[Unit]":
            out += ["PartOf=mtproxy.service", "After=mtproxy.service"]
    if not any(x.startswith("ExecStart=") for x in out):
        raise SystemExit("не разобрал юнит mtproxy.service")
    return "\n".join(out) + "\n"


def build_firewall(text: str) -> str:
    """В правиле «не с lo — drop» добавить порты второго бэкенда."""
    import re as _re
    m = _re.search(r"tcp dport \{([^}]*)\} drop", text)
    if not m:
        raise SystemExit("не нашёл правило tcp dport { … } drop в firewall.nft")
    ports = [p.strip() for p in m.group(1).split(",") if p.strip()]
    for p in (str(BACKEND2_PORT), str(STATS2_PORT)):
        if p not in ports:
            ports.append(p)
    return text[:m.start(1)] + " " + ", ".join(ports) + " " + text[m.end(1):]


def build_bot_slots(key_hex: str, state: Dict) -> str:
    return json.dumps({str(n): slot_secret(key_hex, n) for n in active_slots(state)}, indent=0) + "\n"


# --- файлы -------------------------------------------------------------------

def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def _backup(path: str) -> None:
    if not os.path.exists(path):
        return
    d = os.path.join(P["backup"], "backup-" + time.strftime("%Y-%m-%d"), "tproxy-slots")
    os.makedirs(d, mode=0o700, exist_ok=True)
    dst = os.path.join(d, os.path.basename(path) + "." + time.strftime("%H%M%S"))
    shutil.copy2(path, dst)
    os.chmod(dst, 0o600)


def _write(path: str, text: str, mode: int, group: Optional[str] = None) -> bool:
    """Атомарно; True — если содержимое изменилось."""
    if _read(path) == text:
        return False
    _backup(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    if _is_root():
        os.chown(tmp, 0, grp.getgrnam(group).gr_gid if group else 0)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def _is_root() -> bool:
    return getattr(os, "geteuid", lambda: 1)() == 0


def load_key() -> str:
    k = (_read(P["key"]) or "").strip()
    if not HEX64.match(k):
        raise SystemExit(f"нет мастер-ключа ({P['key']}): создайте его через init или перенесите через import")
    return k


def load_state() -> Dict:
    raw = _read(P["state"])
    if raw is None:
        return {"count": MAX_SLOTS, "off": [], "legacy": True}
    st = json.loads(raw)
    st["off"] = sorted(set(int(x) for x in st.get("off", [])))
    return st


def save_state(st: Dict) -> None:
    _write(P["state"], json.dumps(st, indent=2) + "\n", 0o644)


def legacy_and_template() -> Tuple[str, Dict]:
    """Старый общий секрет и шаблон профиля. При первом запуске берётся из профиля default."""
    prof = json.loads(_read(P["profiles"]) or '{"profiles": []}')
    default = next((p for p in prof.get("profiles", []) if p.get("name") == "default"), None)
    saved = (_read(P["legacy"]) or "").strip()
    if not saved:
        if not default or not HEX32.match(str(default.get("secret", ""))):
            raise SystemExit("не нашёл старый профиль default в profiles.json — сначала обычная установка relay")
        saved = default["secret"]
        _write(P["legacy"], saved + "\n", 0o400)
    template = default or (prof.get("profiles") or [{}])[0]
    if "backend" not in template:
        template = dict(template, backend="127.0.0.1:2398", carrier_mode="https")
    return saved, template


def _run(cmd: List[str]) -> None:
    subprocess.run(cmd, check=True)


def apply(st: Dict, key: str, run=None, *, update_bot=True, manage_infrastructure=True) -> List[str]:
    """Пересобрать файлы; перезапустить только то, что изменилось. Возвращает перезапущенные службы."""
    run = run or _run
    legacy, template = legacy_and_template()
    restart, reload_units = set(), False

    profiles = json.dumps(build_profiles(key, st, legacy, template), indent=2) + "\n"
    if _read(P["profiles"]) != profiles:
        fd, tmp = tempfile.mkstemp()
        with os.fdopen(fd, "w") as f:
            f.write(profiles)
        try:
            if os.path.exists(P["relay_bin"]):  # relay сам проверит файл до замены рабочего
                run([P["relay_bin"], "-config", P["relay_config"], "-profiles-file", tmp, "-check"])
        finally:
            os.unlink(tmp)
        _write(P["profiles"], profiles, 0o400)
        restart.add("tproxy-server")

    if os.path.exists(P["mtproxy_env"]):
        if _write(P["mtproxy_env"], build_mtproxy_env(_read(P["mtproxy_env"]) or "", key, st), 0o640, "mtproxy"):
            restart.add("mtproxy")
        if manage_infrastructure and _write(P["mtproxy_dropin"], MTPROXY_DROPIN, 0o644):
            reload_units = True
            restart.add("mtproxy")

    if manage_infrastructure and int(st["count"]) > MAX_SLOTS and os.path.exists(P["firewall"]):
        if _write(P["firewall"], build_firewall(_read(P["firewall"]) or ""), 0o644):
            restart.add("tproxy-firewall")
    if int(st["count"]) > MAX_SLOTS and os.path.exists(P["mtproxy_env"]):
        base = "\n".join(ln for ln in (_read(P["mtproxy_env"]) or "").splitlines()
                         if not ln.startswith(("MTPROXY_SECRET=", "MTPROXY_EXTRA_ARGS=")))
        if _write(P["mtproxy2_env"], build_mtproxy2_env(base, key, st), 0o640, "mtproxy"):
            restart.add("mtproxy2")
        if manage_infrastructure and _write(P["mtproxy2_unit"], build_mtproxy2_unit(_read(P["mtproxy_unit"]) or ""), 0o644):
            reload_units = True
            restart.add("mtproxy2")
            restart.add("enable-mtproxy2")

    if update_bot and os.path.isdir(P["bot_secrets"]):
        if _write(os.path.join(P["bot_secrets"], "proxy_slots"), build_bot_slots(key, st), 0o600):
            restart.add("vpnbot")
        if _write(P["bot_dropin"], BOT_DROPIN, 0o644):
            reload_units = True
            restart.add("vpnbot")

    if reload_units:
        run(["systemctl", "daemon-reload"])
    if "enable-mtproxy2" in restart:
        run(["systemctl", "enable", "mtproxy2"])
    order = [s for s in ("tproxy-firewall", "mtproxy", "mtproxy2", "tproxy-server", "vpnbot") if s in restart]
    for svc in order:
        run(["systemctl", "restart", svc])
    print("перезапущено:", ", ".join(order) if order else "ничего (всё уже так)")
    status(st)
    return order


def change_access(action: str, slots: List[int], *, update_bot=True) -> None:
    st = load_state()
    if any(not 1 <= slot <= st["count"] for slot in slots):
        raise ValueError("invalid slot number for this installation")
    key = load_key()
    off = set(st["off"])
    st["off"] = sorted(off | set(slots) if action == "off" else off - set(slots))
    apply(st, key, update_bot=update_bot)
    save_state(st)


def status(st: Dict) -> None:
    act = active_slots(st)
    print(f"слотов: {st['count']}, включено: {len(act)}"
          + (f", отозваны: {' '.join(map(str, st['off']))}" if st["off"] else "")
          + f"; общий секрет в relay: {'вкл' if st.get('legacy', True) else 'выкл'}")


def main(argv: Optional[List[str]] = None) -> None:
    ap = argparse.ArgumentParser(prog="tproxy-slots", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init")
    p_init.add_argument("--count", type=int, default=MAX_SLOTS)
    sub.add_parser("export-key")
    sub.add_parser("import")
    sub.add_parser("status")
    sub.add_parser("apply")
    for name in ("off", "on"):
        sub.add_parser(name).add_argument("slots", nargs="+", type=int)
    sub.add_parser("legacy").add_argument("mode", choices=("on", "off"))
    sub.add_parser("expand").add_argument("--count", type=int, default=MAX_TOTAL)
    a = ap.parse_args(argv)
    if not _is_root() and not os.environ.get("TPROXY_SLOTS_ROOT"):
        sys.exit("запустите от root")

    if a.cmd == "init":
        if not 1 <= a.count <= MAX_SLOTS:
            sys.exit(f"--count от 1 до {MAX_SLOTS}")
        if _read(P["key"]):
            sys.exit("мастер-ключ уже есть — init не нужен (status / apply)")
        os.makedirs(os.path.dirname(P["key"]), mode=0o700, exist_ok=True)
        _write(P["key"], secrets.token_hex(32) + "\n", 0o400)
        st = {"count": a.count, "off": [], "legacy": True}
        save_state(st)
        apply(st, load_key())
        print("Для второго сервера используется тот же мастер-ключ.")
    elif a.cmd == "export-key":
        print(load_key())
        print("Это секрет: передайте его через скрытый ввод команды «tproxy-slots import».", file=sys.stderr)
    elif a.cmd == "import":
        if _read(P["key"]):
            sys.exit("мастер-ключ уже есть")
        k = getpass.getpass("мастер-ключ (64 hex, ввод скрыт): ").strip().lower()
        if not HEX64.match(k):
            sys.exit("нужно 64 шестнадцатеричных символа")
        os.makedirs(os.path.dirname(P["key"]), mode=0o700, exist_ok=True)
        _write(P["key"], k + "\n", 0o400)
        st = load_state()
        save_state(st)
        apply(st, k)
    elif a.cmd == "status":
        status(load_state())
    elif a.cmd == "apply":
        apply(load_state(), load_key())
    elif a.cmd in ("off", "on"):
        change_access(a.cmd, a.slots)
    elif a.cmd == "expand":
        if not MAX_SLOTS < a.count <= MAX_TOTAL:
            sys.exit(f"--count от {MAX_SLOTS + 1} до {MAX_TOTAL}")
        st = load_state()
        if a.count < int(st["count"]):
            sys.exit(f"уже {st['count']} слотов — уменьшать нельзя (выданные ключи перестали бы работать)")
        st["count"] = a.count
        key = load_key()
        save_state(st)
        apply(st, key)
    elif a.cmd == "legacy":
        st = load_state()
        st["legacy"] = a.mode == "on"
        key = load_key()
        save_state(st)
        apply(st, key)


if __name__ == "__main__":
    if _is_root() and not os.environ.get("TPROXY_SLOTS_ROOT"):
        import fcntl
        with open("/run/netwatch-proxy-slots.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            main()
    else:
        main()
