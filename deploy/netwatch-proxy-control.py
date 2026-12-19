#!/usr/bin/env python3
"""Handle one proxy key request from a protected systemd Unix socket."""

from contextlib import redirect_stdout
import json
from pathlib import Path
import runpy
import subprocess
import sys
from types import SimpleNamespace


def managed_state(manager):
    st = manager.load_state()
    key = manager.load_key()
    legacy, template = manager.legacy_and_template()
    profiles = json.loads(Path(manager.P["profiles"]).read_bytes())
    if profiles != manager.build_profiles(key, st, legacy, template):
        raise ValueError("proxy profiles differ from the managed slots")
    return st, key


def handle(request, manager, setup):
    if not isinstance(request, dict) or set(request) != {"action", "slots"}:
        raise ValueError("invalid request")
    action, slots = request["action"], request["slots"]
    if action not in ("off", "on", "check") or not isinstance(slots, list) or len(slots) > 31:
        raise ValueError("invalid operation")
    if not slots and action != "check":
        raise ValueError("slot change requires slot numbers")
    if any(type(slot) is not int or not 1 <= slot <= 31 for slot in slots):
        raise ValueError("invalid slots")
    if any(not Path(manager.P[name]).is_file() for name in ("key", "legacy", "state", "profiles", "relay_bin")):
        raise ValueError("slot management has not been configured")
    if action == "check":
        st, _ = managed_state(manager)
        if any(slot > st["count"] for slot in slots):
            raise ValueError("slot is not present at this node")
        subprocess.run(["systemctl", "is-active", "--quiet", "tproxy-server"], check=True, timeout=5)
        return
    units = []

    def run(command):
        if command[:2] == ["systemctl", "restart"]:
            units.append(command[2])
        timeout = 28 if command[:2] == ["systemctl", "restart"] else 8
        subprocess.run(command, check=True, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    paths = ("state", "profiles", "mtproxy_env", "mtproxy2_env")
    try:
        with setup.restore_on_error(Path(manager.P[name]) for name in paths):
            st, key = managed_state(manager)
            if any(slot > st["count"] for slot in slots):
                raise ValueError("slot is not present at this node")
            off = set(st["off"])
            st["off"] = sorted(off | set(slots) if action == "off" else off - set(slots))
            with redirect_stdout(sys.stderr):
                manager.apply(st, key, run, update_bot=False, manage_infrastructure=False)
            manager.save_state(st)
            for unit in (*units, "tproxy-server"):
                run(["systemctl", "is-active", "--quiet", unit])
    except BaseException:
        if units:
            run(["systemctl", "daemon-reload"])
            for unit in units:
                try:
                    run(["systemctl", "restart", unit])
                except (OSError, subprocess.SubprocessError):
                    print(f"Proxy control: could not recover {unit}", file=sys.stderr)
        raise


def main():
    import fcntl

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    manager = SimpleNamespace(**runpy.run_path(str(root / "deploy/tproxy-slots.py")))
    manager.P["backup"] = "/var/backups/netwatch-proxy-control"
    setup = SimpleNamespace(**runpy.run_path(str(root / "deploy/netwatch-setup.py")))
    response = {"ok": False}
    try:
        wire = sys.stdin.buffer.readline(2048)
        if wire.endswith(b"\n"):
            with open("/run/netwatch-proxy-slots.lock", "a", encoding="utf-8") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                handle(json.loads(wire), manager, setup)
            response["ok"] = True
    except (OSError, SystemExit, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = f" errno={error.errno}" if isinstance(error, OSError) else ""
        print(f"Proxy control: slot request failed ({type(error).__name__}{detail})", file=sys.stderr)
    print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
