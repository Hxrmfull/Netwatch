"""Client for the privileged, local-only proxy key control socket."""

from concurrent.futures import ThreadPoolExecutor
import json
import socket


def change_at(path, action, slots):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(6 if action == "check" else 32)
        client.connect(path)
        client.sendall(json.dumps({"action": action, "slots": slots}).encode() + b"\n")
        with client.makefile("rb") as stream:
            response = json.loads(stream.readline(2048))
    return isinstance(response, dict) and response.get("ok") is True


def change(nodes, action, slots, *, peer=None):
    def at_node(path):
        try:
            if path == "ha-peer":
                return peer is not None and peer.proxy_key_change(action, slots)
            return change_at(path, action, slots)
        except (OSError, ValueError):
            return False

    if not nodes:
        return {}
    with ThreadPoolExecutor(max_workers=min(len(nodes), 8)) as executor:
        return dict(zip(nodes, executor.map(at_node, nodes.values())))
