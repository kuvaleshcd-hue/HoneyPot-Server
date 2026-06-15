"""
Honeypot Logger — writes structured JSON logs for every event.
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path(__file__).parent.parent / "logs"
LOG_DIR.mkdir(exist_ok=True)

EVENTS_FILE  = LOG_DIR / "events.jsonl"
SUMMARY_FILE = LOG_DIR / "summary.log"

# Plain text logger for human-readable output
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(SUMMARY_FILE),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("honeypot")


def _write(record: dict):
    record["timestamp"] = datetime.now(timezone.utc).isoformat()
    with open(EVENTS_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")


class HoneypotLogger:
    def log_connection(self, ip: str, port: int, protocol: str):
        record = {"event": "connection", "ip": ip, "port": port, "protocol": protocol}
        _write(record)
        log.info(f"[{protocol}] New connection from {ip}:{port}")

    def log_auth_attempt(self, ip: str, port: int, username: str,
                         password: str, success: bool, protocol: str):
        record = {
            "event": "auth_attempt",
            "ip": ip, "port": port,
            "username": username, "password": password,
            "success": success, "protocol": protocol,
        }
        _write(record)
        status = "SUCCESS" if success else "FAILED"
        log.warning(f"[{protocol}] Auth {status} from {ip} | user={username} pass={password}")

    def log_command(self, ip: str, username: str, command: str, protocol: str):
        record = {"event": "command", "ip": ip, "username": username,
                  "command": command, "protocol": protocol}
        _write(record)
        log.warning(f"[{protocol}] Command from {ip} ({username}): {command}")

    def log_ftp_action(self, ip: str, action: str, detail: str = ""):
        record = {"event": "ftp_action", "ip": ip, "action": action, "detail": detail}
        _write(record)
        log.info(f"[FTP] {action} from {ip} | {detail}")

    def log_system(self, message: str):
        record = {"event": "system", "message": message}
        _write(record)
        log.info(f"[SYSTEM] {message}")
