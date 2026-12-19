"""Administrative rendering for Netwatch reports."""
from datetime import datetime, timezone
from html import escape


def endpoint(row):
    port = f":{row['port']}" if row.get("port") else ""
    target = row["destination"]
    if ":" in target:
        target = f"[{target}]"
    return f"{target}{port} IPv{row['family']} {row['check'].upper()}"


def incident_line(row):
    state = "Восстановлено" if row.get("ended") else "Обрыв"
    if row.get("resolution") == "endpoint_removed":
        state = "Порт исключён из конфигурации"
    return f"{state} · {endpoint(row)} · {row.get('category', 'UNKNOWN')} · {int(row['duration_s'])} с"


def report_text(report, now):
    if not report:
        return "Отчёт Netwatch недоступен."
    stamp = datetime.fromtimestamp(report["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    stale = " · данные устарели" if now - report["ts"] > 180 else ""
    lines = [f"Netwatch · {report['source']}", f"{stamp}{stale}"]
    proxy = report.get("telegram_proxy")
    if isinstance(proxy, dict):
        sample_time = proxy.get("ts")
        if not isinstance(sample_time, (int, float)) or not 0 <= now - sample_time <= 300:
            lines.append("Telegram WEB-прокси · данные устарели")
        elif proxy.get("ok") is True:
            latency = escape(str(proxy.get("latency_ms", "?"))[:12])
            lines.append(f"Telegram WEB-прокси · Telegram ответил за {latency} мс")
        else:
            stage, error, count = (escape(str(proxy.get(key, "?"))[:32])
                                   for key in ("stage", "error", "consecutive_failures"))
            lines.append(f"Telegram WEB-прокси · {stage} · {error} · сбоев подряд {count}")
    for row in sorted(report.get("checks", []), key=lambda row: row["outcome"] == "OK")[:20]:
        counts = row.get("counts_24h", {})
        availability = f" · {counts.get('OK', 0)}/{sum(counts.values())} за 24 ч" if counts else ""
        outcome = "устарело" if row.get("stale") else row["outcome"]
        lines.append(f"{endpoint(row)} · {outcome}{availability}")
    local_services = report.get("local_services") or {}
    if "ipv6_addresses" in local_services:
        v6addr = local_services["ipv6_addresses"]
        if not v6addr:
            lines.append("Локальный IPv6 · глобальный адрес отсутствует")
    panel = report.get("panel")
    if panel:
        xray = panel.get("xray", {})
        lines.append(f"Xray · {xray.get('state') or '?'} {xray.get('version') or ''}")
        if panel.get("unavailable"):
            lines.append("API недоступен для " + ", ".join(panel["unavailable"]))
        traffic = [row for row in panel.get("traffic", []) if row.get("online_clients") is not None]
        if traffic:
            lines.append("Активны по данным панели · " + " · ".join(
                f"профиль {row['id']}  {row['online_clients']}/{row['attached_clients']}" for row in traffic[:5]
            ))
    config = (report.get("inventory") or {}).get("config", {})
    if config:
        lines.append(f"Профили · {len(config['profiles'])} · outbound · {len(config['outbounds'])}")
    for change in report.get("changes", [])[:3]:
        if change["type"] == "config_change":
            lines.append(f"Конфигурация · {change['current'][:12]} · {', '.join(change['sections'])}")
        elif change["type"] == "route_change":
            lines.append(f"Маршрут изменился · {endpoint(change)}")
        elif change["type"] == "service_change":
            lines.append(f"Состояние изменилось · {change['service']}")
    lines.extend(incident_line(row) for row in report.get("incidents", [])[:8])
    for row in report.get("legacy_incidents", [])[:3]:
        started = datetime.fromtimestamp(row["started"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        duration = f"{int(row['duration_s'])} с" if row.get("ended") else "архив заканчивается до восстановления"
        lines.append(f"Архив · {started} · {duration}")
    return "\n".join(lines)[:3500]


def compare_directions(local, peer, now):
    if not local or not peer or min(local["ts"], peer["ts"]) < now - 180:
        return []
    def results(report):
        return {(row["family"], row["check"], row["port"]): row for row in report.get("checks", [])
                if row["destination"] == report.get("peer_target") and row["check"] in {"icmp", "tcp"}
                and now - row["ts"] <= 90}
    first, second = results(local), results(peer)
    observations = []
    timeout_codes = {"TCP_TIMEOUT", "ICMP_NO_REPLY", "HOST_UNREACHABLE", "NETWORK_UNREACHABLE"}
    for key in first.keys() & second.keys():
        a, b = first[key], second[key]
        if abs(a["ts"] - b["ts"]) > 30:
            continue
        if a["outcome"] == "OK" and b["outcome"] in timeout_codes:
            failed, target, row = peer, local, b
        elif b["outcome"] == "OK" and a["outcome"] in timeout_codes:
            failed, target, row = local, peer, a
        else:
            continue
        observations.append(f"Асимметрия · {failed['source']} → {target['source']} · {endpoint(row)}")
    return sorted(observations)[:4]


def chain_candidates(local, peer):
    """Match configured next-hop address and port, with an explicit unverified label."""
    if not local or not peer:
        return []
    local_inventory = (local.get("inventory") or {}).get("config") or {}
    peer_inventory = (peer.get("inventory") or {}).get("config") or {}
    target = local.get("peer_target", "").lower().rstrip(".")
    addresses = {target, *local.get("peer_ips", [])}
    addresses.update(row["address"] for row in local.get("checks", [])
                     if row["destination"] == target and row.get("address"))
    inbound_ports = {row["port"] for row in peer_inventory.get("profiles", [])
                     if row.get("enabled") and row["port"]}
    health = {row["tag"]: row["alive"] for row in (local.get("panel") or {}).get("observatory", [])}
    outbounds = {row["tag"]: row for row in local_inventory.get("outbounds", []) if row["tag"]}
    chains = []
    for route in local_inventory.get("routes", []):
        outbound = outbounds.get(route["outbound"])
        if not outbound:
            continue
        for dest in outbound["destinations"]:
            if dest["host"] in addresses and dest["port"] in inbound_ports:
                chains.append({"inbound_tags": route["inbounds"], "outbound_tag": outbound["tag"],
                               "destination": dest, "observatory_alive": health.get(outbound["tag"]),
                               "peer": peer["source"], "verification": "configuration_match"})
    return chains[:32]


def agent_evidence(reports, now):
    observations = []
    for report in reports.values():
        observed = report["received"]
        if not 0 <= now - observed <= 900:
            continue
        body = report["body"]
        if not body.get("internet", True):
            continue
        checks = [row for row in body.get("results", []) if isinstance(row, dict)
                  and type(row.get("ok")) is bool and isinstance(row.get("key"), str)
                  and row["key"].startswith(("profile:", "big:"))]
        if checks:
            observations.append({"ts": observed, "checks": len(checks), "failures": sum(not row["ok"] for row in checks)})
    return observations[:32]
