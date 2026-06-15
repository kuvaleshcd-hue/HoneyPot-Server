"""
main.py — Starts SSH honeypot, FTP honeypot, and Flask dashboard
in separate threads. Run with: python main.py
"""

import sys
import threading
import time
import signal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from honeypot.logger import HoneypotLogger
from honeypot.ssh_honeypot import SSHHoneypot
from honeypot.ftp_honeypot import FTPHoneypot
from dashboard.app import app

BANNER = """
╔══════════════════════════════════════════════════════╗
║          🍯  HONEYPOT MONITOR  🍯                    ║
║                                                      ║
║  SSH Honeypot  →  localhost:2222                     ║
║  FTP Honeypot  →  localhost:2121                     ║
║  Dashboard     →  http://localhost:8080              ║
║                                                      ║
║  Press Ctrl+C to stop all services                   ║
╚══════════════════════════════════════════════════════╝
"""


def run_ssh(logger):
    hp = SSHHoneypot(host="0.0.0.0", port=2222, logger=logger)
    hp.start()


def run_ftp(logger):
    hp = FTPHoneypot(host="0.0.0.0", port=2121, logger=logger)
    hp.start()


def run_dashboard():
    app.run(host="0.0.0.0", port=8080, debug=False, use_reloader=False)


if __name__ == "__main__":
    print(BANNER)

    logger = HoneypotLogger()
    logger.log_system("Honeypot system starting up")

    threads = [
        threading.Thread(target=run_ssh,       args=(logger,), daemon=True, name="SSH"),
        threading.Thread(target=run_ftp,       args=(logger,), daemon=True, name="FTP"),
        threading.Thread(target=run_dashboard,              daemon=True, name="Dashboard"),
    ]

    for t in threads:
        t.start()
        time.sleep(0.3)

    print("\n[*] All services running. Open http://localhost:8080 in your browser.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot…")
        logger.log_system("Honeypot system stopped")
        sys.exit(0)
