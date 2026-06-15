"""
GeoLookup — resolves attacker IPs to country/city using ip-api.com (free, no key needed).
Results are cached to avoid hammering the API.
"""

import json
import time
import urllib.request
import urllib.error
from pathlib import Path

CACHE_FILE = Path(__file__).parent.parent / "logs" / "geo_cache.json"
_cache: dict = {}


def _load_cache():
    global _cache
    if CACHE_FILE.exists():
        try:
            _cache = json.loads(CACHE_FILE.read_text())
        except Exception:
            _cache = {}


def _save_cache():
    CACHE_FILE.parent.mkdir(exist_ok=True)
    CACHE_FILE.write_text(json.dumps(_cache, indent=2))


_load_cache()

PRIVATE_PREFIXES = ("10.", "172.", "192.168.", "127.", "::1", "localhost")


def is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in PRIVATE_PREFIXES)


def lookup(ip: str) -> dict:
    """
    Returns a dict with keys: ip, country, countryCode, city, lat, lon, isp, org.
    Returns placeholder data for private/loopback IPs.
    """
    if is_private(ip):
        return {
            "ip": ip, "country": "Local", "countryCode": "LO",
            "city": "localhost", "lat": 0.0, "lon": 0.0,
            "isp": "local", "org": "local",
        }

    if ip in _cache:
        return _cache[ip]

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,query"
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            result = {
                "ip": ip,
                "country": data.get("country", "Unknown"),
                "countryCode": data.get("countryCode", "??"),
                "city": data.get("city", "Unknown"),
                "lat": data.get("lat", 0.0),
                "lon": data.get("lon", 0.0),
                "isp": data.get("isp", ""),
                "org": data.get("org", ""),
            }
            _cache[ip] = result
            _save_cache()
            time.sleep(0.15)   # Respect free tier rate limit
            return result
    except Exception:
        pass

    # Fallback if API fails
    fallback = {
        "ip": ip, "country": "Unknown", "countryCode": "??",
        "city": "Unknown", "lat": 0.0, "lon": 0.0,
        "isp": "", "org": "",
    }
    return fallback


class GeoLookup:
    def get(self, ip: str) -> dict:
        return lookup(ip)
