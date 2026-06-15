# 🍯 HoneyPot Monitor — Elevate Labs Cybersecurity Internship Task 8

A complete honeypot system that logs SSH and FTP connection attempts, analyzes attack patterns, geolocates attacker IPs, and visualizes everything in a live web dashboard.

---

## 📁 Project Structure

```
honeypot-project/
├── honeypot/
│   ├── ssh_honeypot.py        # SSH listener (port 2222)
│   ├── ftp_honeypot.py        # FTP listener (port 2121)
│   ├── logger.py              # Structured JSON event logger
│   ├── analyzer.py            # Log parser & statistics engine
│   ├── geo_lookup.py          # IP geolocation via ip-api.com
│   └── fail2ban_integration.py # Blocklist & fail2ban config generator
├── dashboard/
│   ├── app.py                 # Flask REST API + web server
│   └── templates/index.html   # Live attack dashboard
├── logs/                      # Auto-created; all log files go here
│   ├── events.jsonl           # Structured event log (one JSON per line)
│   ├── summary.log            # Human-readable log
│   ├── blocklist.txt          # Auto-generated IP blocklist
│   ├── honeypot_jail.conf     # Fail2ban config snippet
│   └── block_ips.sh           # UFW block script
├── config/                    # Auto-created; SSH host key stored here
├── main.py                    # Entry point — starts all services
├── simulate_attacks.py        # Test simulator (no real traffic needed)
├── requirements.txt
├── Dockerfile
└── docker-compose.yml
```

---

## 🚀 Quick Start — 3 Methods

### Method 1: Docker (Recommended — easiest)

```bash
# 1. Install Docker Desktop from https://www.docker.com/products/docker-desktop/
# 2. Open a terminal in VS Code (Ctrl+`) and run:
docker compose up --build
```

Open http://localhost:8080 in your browser. Done!

---

### Method 2: Python Virtual Environment

```bash
# In VS Code terminal:
python -m venv venv

# Windows:
venv\Scripts\activate

# Mac/Linux:
source venv/bin/activate

pip install -r requirements.txt
python main.py
```

Open http://localhost:8080

---

### Method 3: Generate Test Data First (No Network Needed)

If you want to see the dashboard populated immediately without waiting for real connections:

```bash
# In a second terminal (with venv activated):
python simulate_attacks.py 80

# Then start the main app:
python main.py
```

---

## 🧪 Testing the Honeypots

### Test SSH honeypot (from another terminal):
```bash
ssh root@localhost -p 2222
# Try any password — it will be logged and rejected
```

### Test FTP honeypot:
```bash
ftp localhost 2121
# Enter any username and password — logged and rejected
```

### Check live logs:
```bash
# Watch events in real time
tail -f logs/events.jsonl
tail -f logs/summary.log
```

---

## 📊 Dashboard Features

| Feature | Description |
|---|---|
| Stat Cards | Total connections, auth attempts, unique IPs, commands |
| Timeline Chart | Connections per hour over time |
| Protocol Breakdown | SSH vs FTP pie chart |
| Top Usernames/Passwords | Most common credentials tried |
| Top Commands | Commands entered by attackers |
| World Map | IP geolocation dots sized by attempt count |
| Live Feed | Real-time scrolling event log |
| Blocklist Generator | One-click fail2ban + UFW block script |

---

## 🔒 Fail2ban Integration

Click **"Generate Blocklist"** in the dashboard, or run manually:

```python
from honeypot.fail2ban_integration import generate
result = generate(threshold=3)  # Block IPs with 3+ attempts
print(result)
```

This produces three files in `logs/`:
- `blocklist.txt` — list of offending IPs
- `honeypot_jail.conf` — copy to `/etc/fail2ban/jail.d/` on Linux
- `block_ips.sh` — run with `bash logs/block_ips.sh` to UFW-block all IPs

---

## 📝 Log Format

Every event is written as one JSON line to `logs/events.jsonl`:

```json
{"event": "connection",   "ip": "45.142.212.100", "port": 2222, "protocol": "SSH", "timestamp": "2024-01-15T14:23:01+00:00"}
{"event": "auth_attempt", "ip": "45.142.212.100", "port": 2222, "username": "root", "password": "123456", "success": false, "protocol": "SSH", "timestamp": "2024-01-15T14:23:02+00:00"}
```

---

## ⚠️ Important — Ethical Use

This honeypot is intended for:
- **Lab environments** (local VM, Docker on your own machine)
- **Educational purposes** (internship tasks, learning attack patterns)
- **Networks you own or have explicit permission to monitor**

Do **not** deploy on a public IP without proper authorization and legal clearance.

---

## 🛠️ VS Code Tips

1. Install the **Python** and **Docker** extensions
2. Use **Ctrl+`** to open the integrated terminal
3. Use the **Ports** panel (bottom bar) to see forwarded ports in Docker
4. The `logs/` folder auto-appears after first run — open `events.jsonl` to inspect raw data

---

## 📸 Output

### Dashboard — Attacker IP Geolocation Map & Intelligence

![Dashboard Map and Geo Intelligence](output/dashboard_map_and_geo.png)

### Dashboard — Top Attacker IPs, Blocklist Generator & Live Event Feed

![Dashboard Stats and Events](output/dashboard_stats_and_events.png)

---

## 📋 Deliverables Checklist (Elevate Labs Task 8)

- [x] SSH honeypot service (port 2222)
- [x] FTP honeypot service (port 2121)
- [x] Structured JSON event logs (`logs/events.jsonl`)
- [x] Human-readable summary log (`logs/summary.log`)
- [x] Log analysis — top IPs, usernames, passwords, commands
- [x] Fail2ban config generation
- [x] UFW block script generation
- [x] IP geolocation (ip-api.com, no API key needed)
- [x] World map visualization (Leaflet.js)
- [x] Live web dashboard with charts (Chart.js)
- [x] Docker deployment
- [x] Attack simulator for testing
