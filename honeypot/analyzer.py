"""
Log Analyzer — reads events.jsonl and produces attack statistics.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path
from honeypot.geo_lookup import lookup

EVENTS_FILE = Path(__file__).parent.parent / "logs" / "events.jsonl"


def load_events() -> list:
    if not EVENTS_FILE.exists():
        return []
    events = []
    with open(EVENTS_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return events


def analyze() -> dict:
    events = load_events()

    connections   = [e for e in events if e.get("event") == "connection"]
    auth_attempts = [e for e in events if e.get("event") == "auth_attempt"]
    commands      = [e for e in events if e.get("event") == "command"]
    ftp_actions   = [e for e in events if e.get("event") == "ftp_action"]

    # Top IPs
    ip_counter = Counter(e["ip"] for e in connections if "ip" in e)

    # Top usernames / passwords
    username_counter = Counter(e["username"] for e in auth_attempts if "username" in e)
    password_counter = Counter(e["password"] for e in auth_attempts
                               if "password" in e and e["password"] != "[pubkey]")

    # Top commands
    cmd_counter = Counter(e["command"] for e in commands if "command" in e)

    # Protocol breakdown
    protocol_counter = Counter(e.get("protocol", "?") for e in connections)

    # Timeline — connections per hour
    timeline = defaultdict(int)
    for e in connections:
        ts = e.get("timestamp", "")
        if len(ts) >= 13:
            hour = ts[:13]   # "2024-01-15T14"
            timeline[hour] += 1

    # Geo data for top 20 IPs
    geo_data = []
    for ip, count in ip_counter.most_common(20):
        geo = lookup(ip)
        geo["count"] = count
        geo_data.append(geo)

    return {
        "total_connections": len(connections),
        "total_auth_attempts": len(auth_attempts),
        "total_commands": len(commands),
        "total_ftp_actions": len(ftp_actions),
        "top_ips": ip_counter.most_common(10),
        "top_usernames": username_counter.most_common(10),
        "top_passwords": password_counter.most_common(10),
        "top_commands": cmd_counter.most_common(10),
        "protocol_breakdown": dict(protocol_counter),
        "timeline": dict(sorted(timeline.items())),
        "geo_data": geo_data,
        "raw_events": events[-200:],   # Last 200 events for live feed
    }
