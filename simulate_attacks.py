"""
simulate_attacks.py — Generates realistic-looking log entries for testing
the dashboard WITHOUT connecting to real honeypot ports.

Run: python simulate_attacks.py
"""

import sys
import time
import random
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from honeypot.logger import HoneypotLogger

# Simulated attacker IPs (public ranges, for demo only)
FAKE_IPS = [
    "45.142.212.100", "185.220.101.45", "194.165.16.78",
    "91.240.118.172", "103.124.105.25", "62.210.93.6",
    "222.186.42.137", "106.75.98.10",  "5.188.86.172",
    "192.99.14.26",   "141.98.10.56",  "89.248.165.200",
]

COMMON_USERS = ["root", "admin", "ubuntu", "user", "test", "pi", "oracle", "postgres"]
COMMON_PASS  = ["123456", "password", "admin", "root", "toor", "12345", "letmein", "qwerty"]
SSH_CMDS     = ["ls", "whoami", "id", "uname -a", "cat /etc/passwd", "ps aux", "history"]
PROTOCOLS    = ["SSH", "FTP"]


def simulate(n_events: int = 50, delay: float = 0.05):
    logger = HoneypotLogger()
    print(f"[Simulator] Generating {n_events} fake attack events…")

    for i in range(n_events):
        ip       = random.choice(FAKE_IPS)
        protocol = random.choice(PROTOCOLS)
        port     = 2222 if protocol == "SSH" else 2121

        # Connection
        logger.log_connection(ip=ip, port=port, protocol=protocol)

        # Auth attempt(s)
        for _ in range(random.randint(1, 4)):
            logger.log_auth_attempt(
                ip=ip, port=port,
                username=random.choice(COMMON_USERS),
                password=random.choice(COMMON_PASS),
                success=False, protocol=protocol,
            )

        # Occasional command (SSH only)
        if protocol == "SSH" and random.random() > 0.6:
            logger.log_command(
                ip=ip,
                username=random.choice(COMMON_USERS),
                command=random.choice(SSH_CMDS),
                protocol="SSH",
            )

        if delay:
            time.sleep(delay)

    print(f"[Simulator] Done. Check logs/events.jsonl and the dashboard.")


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    simulate(n_events=count)
