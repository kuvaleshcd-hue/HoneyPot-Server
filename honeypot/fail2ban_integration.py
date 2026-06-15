"""
Fail2ban Integration — reads honeypot logs and outputs:
  1. A list of IPs that exceeded the threshold (blocklist.txt)
  2. A ready-to-use fail2ban jail config snippet
  3. UFW block commands for manual use
"""

from collections import Counter
from pathlib import Path
from honeypot.analyzer import load_events

OUTPUT_DIR = Path(__file__).parent.parent / "logs"
BLOCKLIST  = OUTPUT_DIR / "blocklist.txt"
F2B_CONF   = OUTPUT_DIR / "honeypot_jail.conf"
UFW_SCRIPT = OUTPUT_DIR / "block_ips.sh"

DEFAULT_THRESHOLD = 3   # Block after this many attempts


def generate(threshold: int = DEFAULT_THRESHOLD) -> dict:
    events = load_events()
    auth_events = [e for e in events if e.get("event") == "auth_attempt"]

    ip_counts = Counter(e["ip"] for e in auth_events if "ip" in e)
    bad_ips   = [ip for ip, count in ip_counts.items() if count >= threshold]

    # --- blocklist.txt ---
    OUTPUT_DIR.mkdir(exist_ok=True)
    with open(BLOCKLIST, "w") as f:
        f.write("# Honeypot generated blocklist\n")
        f.write(f"# IPs with >= {threshold} auth attempts\n\n")
        for ip in sorted(bad_ips):
            f.write(f"{ip}\n")

    # --- fail2ban jail config ---
    with open(F2B_CONF, "w") as f:
        f.write("""# ============================================================
# Fail2ban jail config for Honeypot SSH/FTP
# Copy this to /etc/fail2ban/jail.d/honeypot.conf
# ============================================================

[honeypot-ssh]
enabled   = true
port      = ssh,2222
logpath   = /path/to/honeypot/logs/summary.log
maxretry  = 3
findtime  = 600
bantime   = 3600
filter    = honeypot-ssh

[honeypot-ftp]
enabled   = true
port      = ftp,2121
logpath   = /path/to/honeypot/logs/summary.log
maxretry  = 3
findtime  = 600
bantime   = 3600
filter    = honeypot-ftp
""")

    # --- UFW shell script ---
    with open(UFW_SCRIPT, "w") as f:
        f.write("#!/bin/bash\n")
        f.write("# Auto-generated UFW block script from honeypot logs\n\n")
        for ip in sorted(bad_ips):
            f.write(f"sudo ufw deny from {ip} to any\n")
        f.write("\necho 'Done. Blocked {} IPs.'\n".format(len(bad_ips)))
    UFW_SCRIPT.chmod(0o755)

    return {
        "blocked_ips": bad_ips,
        "count": len(bad_ips),
        "threshold": threshold,
        "blocklist_path": str(BLOCKLIST),
        "f2b_conf_path": str(F2B_CONF),
        "ufw_script_path": str(UFW_SCRIPT),
    }
