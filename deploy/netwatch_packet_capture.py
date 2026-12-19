#!/usr/bin/env python3
"""Keep a bounded, header-only record of TCP handshakes with one Netwatch peer."""

import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import time


STORE = Path("/var/lib/netwatch-packets/headers.sqlite")
DAY = 86400
KEEP_SECONDS = 7 * DAY
MAX_ROWS = 150_000
LINE = re.compile(
    r"^(\d+)\.(\d{1,6}) .*?\bIP ([\d.]+)\.(\d+) > ([\d.]+)\.(\d+): Flags \[([A-Z.]+)\](.*)$"
)


def parse(line, peer, port):
    match = LINE.match(line)
    if not match:
        return None
    sec, fraction, source, sport, destination, dport, flags, tail = match.groups()
    if peer not in (source, destination) or port not in (int(sport), int(dport)):
        return None
    if "S" not in flags and "R" not in flags:
        return None
    def field(name):
        found = re.search(rf"\b{name} (\d+)\b", tail)
        return int(found[1]) if found else None
    return (int(sec) * 1_000_000 + int(fraction.ljust(6, "0")), source, int(sport), destination,
            int(dport), flags, field("seq"), field("ack"))


def prune(db, now):
    with db:
        db.execute("DELETE FROM headers WHERE ts < ?", (int((now - KEEP_SECONDS) * 1_000_000),))
        db.execute("DELETE FROM headers WHERE id <= (SELECT max(id) - ? FROM headers)", (MAX_ROWS,))


def capture(peer, port):
    db = sqlite3.connect(STORE, timeout=5)
    db.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA journal_size_limit=1048576;
        CREATE TABLE IF NOT EXISTS headers (
            id INTEGER PRIMARY KEY, ts INTEGER, src TEXT, sport INTEGER, dst TEXT,
            dport INTEGER, flags TEXT, seq INTEGER, ack INTEGER
        );
        CREATE INDEX IF NOT EXISTS headers_by_time ON headers(ts);
    """)
    prune(db, time.time())
    deadline = time.monotonic() + 60
    written = 0
    selector = f"ip and host {peer} and tcp port {port} and (tcp[13] & 6 != 0)"
    with subprocess.Popen(("/usr/bin/tcpdump", "-i", "any", "-nn", "-p", "-l", "-tt", "-S", "-s", "96", selector),
                          stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            row = parse(line, peer, port)
            if row:
                with db:
                    db.execute("INSERT INTO headers(ts,src,sport,dst,dport,flags,seq,ack) VALUES (?,?,?,?,?,?,?,?)", row)
                written += 1
            if written >= 1000 or time.monotonic() >= deadline:
                prune(db, time.time())
                deadline = time.monotonic() + 60
                written = 0
    db.close()
    raise SystemExit(process.returncode or 1)


def export(seconds):
    since = int((time.time() - seconds) * 1_000_000)
    db = sqlite3.connect(STORE.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        cursor = db.execute("SELECT ts,src,sport,dst,dport,flags,seq,ack FROM headers WHERE ts>=? ORDER BY ts,id",
                            (since,))
        names = [col[0] for col in cursor.description]
        for row in cursor:
            print(json.dumps(dict(zip(names, row)), separators=(",", ":")))
    finally:
        db.close()


def compare(local, remote, sender):
    """Compare distinct outbound handshake attempts from the same observation window."""
    def tuples(rows, response):
        return {(r["src"], r["sport"], r["dst"], r["dport"], r["ack"] if response else r["seq"])
                for r in rows if "S" in r["flags"] and ("." in r["flags"]) == response
                and (r["ack"] if response else r["seq"]) is not None}
    sent = tuples(local, False)
    received = tuples(remote, False)
    local_replies = tuples(local, True)
    remote_replies = tuples(remote, True)
    result = Counter()
    for src, sport, dst, dport, seq in sent:
        if src != sender:
            continue
        reply = (dst, dport, src, sport, (seq + 1) % (1 << 32))
        if (src, sport, dst, dport, seq) not in received:
            result["syn_not_seen_at_peer"] += 1
        elif reply not in remote_replies:
            result["syn_ack_not_seen_leaving_peer"] += 1
        elif reply not in local_replies:
            result["syn_ack_not_seen_at_sender"] += 1
        else:
            result["syn_ack_seen_on_both"] += 1
    return dict(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--export-seconds", type=int)
    modes.add_argument("--compare", nargs=3, metavar=("SENDER_JSONL", "PEER_JSONL", "SENDER_IPV4"))
    args = parser.parse_args()
    if args.export_seconds is not None:
        if not 1 <= args.export_seconds <= KEEP_SECONDS:
            parser.error("export interval must be between 1 second and 7 days")
        export(args.export_seconds)
    elif args.compare:
        local, remote, sender = args.compare
        def read(path):
            return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]
        print(json.dumps(compare(read(local), read(remote), str(ipaddress.IPv4Address(sender))), sort_keys=True))
    else:
        peer = str(ipaddress.IPv4Address(os.environ["NETWATCH_CAPTURE_PEER"]))
        port = int(os.environ.get("NETWATCH_CAPTURE_PORT", "443"))
        if not 1 <= port <= 65535:
            parser.error("invalid TCP port")
        capture(peer, port)


if __name__ == "__main__":
    main()
