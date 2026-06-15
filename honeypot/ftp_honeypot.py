"""
FTP Honeypot — listens on port 2121, logs credentials and commands.
Responds with realistic FTP protocol messages but grants no real access.
"""

import socket
import threading
from honeypot.logger import HoneypotLogger


BANNER = "220 ProFTPD 1.3.7 Server (Debian) ready.\r\n"
RESPONSES = {
    "USER": "331 Password required for {arg}.\r\n",
    "PASS": "530 Login incorrect.\r\n",   # Always reject
    "QUIT": "221 Goodbye.\r\n",
    "SYST": "215 UNIX Type: L8\r\n",
    "FEAT": "211-Features:\r\n PASV\r\n SIZE\r\n211 End\r\n",
}
DEFAULT = "500 Unknown command.\r\n"


def _handle(conn, addr, logger):
    ip, port = addr
    try:
        conn.sendall(BANNER.encode())
        current_user = None
        while True:
            data = conn.recv(1024)
            if not data:
                break
            line = data.decode("utf-8", errors="replace").strip()
            if not line:
                continue

            parts = line.split(" ", 1)
            cmd = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""

            if cmd == "USER":
                current_user = arg
                logger.log_auth_attempt(ip=ip, port=port, username=arg,
                                        password="", success=False, protocol="FTP")
                conn.sendall(RESPONSES["USER"].format(arg=arg).encode())
            elif cmd == "PASS":
                logger.log_auth_attempt(ip=ip, port=port,
                                        username=current_user or "?",
                                        password=arg, success=False, protocol="FTP")
                logger.log_ftp_action(ip=ip, action="LOGIN_ATTEMPT",
                                      detail=f"user={current_user} pass={arg}")
                conn.sendall(RESPONSES["PASS"].encode())
            elif cmd == "QUIT":
                conn.sendall(RESPONSES["QUIT"].encode())
                break
            elif cmd in RESPONSES:
                conn.sendall(RESPONSES[cmd].encode())
            else:
                logger.log_ftp_action(ip=ip, action="COMMAND", detail=line)
                conn.sendall(DEFAULT.encode())
    except Exception:
        pass
    finally:
        conn.close()


class FTPHoneypot:
    def __init__(self, host="0.0.0.0", port=2121, logger=None):
        self.host, self.port = host, port
        self.logger = logger or HoneypotLogger()
        self.running = False
        self._sock = None

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(50)
        self.running = True
        self.logger.log_system(f"FTP honeypot listening on {self.host}:{self.port}")
        print(f"[FTP] Listening on port {self.port}")

        while self.running:
            try:
                self._sock.settimeout(1.0)
                conn, addr = self._sock.accept()
                self.logger.log_connection(ip=addr[0], port=addr[1], protocol="FTP")
                threading.Thread(
                    target=_handle, args=(conn, addr, self.logger), daemon=True
                ).start()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self.running = False
        if self._sock:
            self._sock.close()
