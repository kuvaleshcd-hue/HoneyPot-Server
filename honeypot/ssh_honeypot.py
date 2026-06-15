"""
SSH Honeypot — listens on port 2222, logs every connection and
credential attempt. No interactive shell is provided; the connection
is accepted then cleanly closed so the attacker learns nothing useful.
"""

import socket
import threading
import paramiko
import logging
from pathlib import Path
from honeypot.logger import HoneypotLogger

KEY_PATH = Path(__file__).parent.parent / "config" / "ssh_host_rsa_key"

def get_host_key():
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if KEY_PATH.exists():
        return paramiko.RSAKey(filename=str(KEY_PATH))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(KEY_PATH))
    return key

HOST_KEY = get_host_key()


class _Interface(paramiko.ServerInterface):
    """Captures credentials; never grants a shell."""

    def __init__(self, ip, port, logger):
        self.ip, self.port, self.logger = ip, port, logger
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_auth_password(self, username, password):
        self.logger.log_auth_attempt(
            ip=self.ip, port=self.port,
            username=username, password=password,
            success=False, protocol="SSH",
        )
        # Always reject — we only want to log, not grant access
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.logger.log_auth_attempt(
            ip=self.ip, port=self.port,
            username=username, password="[pubkey]",
            success=False, protocol="SSH",
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"


def _handle(sock, addr, logger):
    ip, port = addr
    transport = None
    try:
        transport = paramiko.Transport(sock)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1"
        transport.add_server_key(HOST_KEY)
        iface = _Interface(ip, port, logger)
        try:
            transport.start_server(server=iface)
        except paramiko.SSHException:
            return
        # Wait briefly for auth attempts then disconnect
        transport.accept(timeout=10)
    except Exception as e:
        logging.debug(f"SSH handler error from {ip}: {e}")
    finally:
        if transport:
            try:
                transport.close()
            except Exception:
                pass


class SSHHoneypot:
    def __init__(self, host="0.0.0.0", port=2222, logger=None):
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
        self.logger.log_system(f"SSH honeypot listening on {self.host}:{self.port}")
        print(f"[SSH] Listening on port {self.port}")

        while self.running:
            try:
                self._sock.settimeout(1.0)
                client, addr = self._sock.accept()
                self.logger.log_connection(ip=addr[0], port=addr[1], protocol="SSH")
                threading.Thread(
                    target=_handle, args=(client, addr, self.logger), daemon=True
                ).start()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self.running = False
        if self._sock:
            self._sock.close()
