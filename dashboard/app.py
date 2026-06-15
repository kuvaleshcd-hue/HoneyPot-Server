"""
Dashboard — Flask web app to visualize honeypot attack data.
Runs on port 8080.
"""

import json
import sys
from pathlib import Path
from flask import Flask, render_template, jsonify

sys.path.insert(0, str(Path(__file__).parent.parent))
from honeypot.analyzer import analyze
from honeypot.fail2ban_integration import generate as generate_blocklist

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def stats():
    data = analyze()
    # Make JSON-serializable
    data["top_ips"]       = [{"ip": ip, "count": c} for ip, c in data["top_ips"]]
    data["top_usernames"] = [{"value": u, "count": c} for u, c in data["top_usernames"]]
    data["top_passwords"] = [{"value": p, "count": c} for p, c in data["top_passwords"]]
    data["top_commands"]  = [{"value": cmd, "count": c} for cmd, c in data["top_commands"]]
    return jsonify(data)


@app.route("/api/blocklist")
def blocklist():
    result = generate_blocklist(threshold=3)
    return jsonify(result)


@app.route("/api/events")
def events():
    data = analyze()
    return jsonify({"events": data["raw_events"]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
