"""
ingestion/fetch_crowdsec.py
Enriches IPs from other sources with CrowdSec CTI context.
Free tier supports /smoke/{ip} endpoint only (30 queries/week).
"""

import json
import os
import time
import requests
from pathlib import Path
from tqdm import tqdm
from dotenv import load_dotenv

load_dotenv()

OUT_FILE     = Path("data/raw/crowdsec.json")
CROWDSEC_KEY = os.getenv("CROWDSEC_API_KEY", "")
API_BASE     = "https://cti.api.crowdsec.net/v2"

# Free tier has 30 lookups/week, so we use a small sample
MAX_LOOKUPS = 25

# Source files to pull IPs from
SOURCES = [
    Path("data/raw/blocklist.json"),
    Path("data/raw/otx_pulses.json"),
]


def get_sample_ips() -> list:
    """Get a small sample of IPs from already-fetched sources."""
    ips = set()

    for src in SOURCES:
        if not src.exists():
            continue
        data = json.loads(src.read_text())
        for rec in data[:50]:
            ip = rec.get("ip") or rec.get("ioc_value", "")
            if ip and "." in ip and not ip.startswith(("http", "192.168", "10.", "127.")):
                ips.add(ip)
            if len(ips) >= MAX_LOOKUPS:
                return list(ips)

    return list(ips)[:MAX_LOOKUPS]


def fetch_crowdsec() -> list:
    if not CROWDSEC_KEY:
        print("  Warning: CROWDSEC_API_KEY not set in .env")
        print("  Get a free key at https://app.crowdsec.net/")
        print("  Skipping CrowdSec ingestion.")
        return []

    print("Fetching CrowdSec CTI enrichment...")

    ips = get_sample_ips()
    if not ips:
        print("  No IPs found in other sources. Run blocklist/otx first.")
        return []

    print(f"  Querying CrowdSec for {len(ips)} IPs (free tier limit: 30/week)...")

    headers = {
        "x-api-key":  CROWDSEC_KEY,
        "User-Agent": "cti-knowledge-base/1.0",
    }

    records = []

    for ip in tqdm(ips, desc="Querying CrowdSec"):
        try:
            resp = requests.get(
                f"{API_BASE}/smoke/{ip}",
                headers=headers,
                timeout=15,
            )
            if resp.status_code == 404:
                # IP not in CrowdSec database — that's fine, skip it
                continue
            if resp.status_code == 429:
                print("  Rate limit hit — stopping.")
                break
            resp.raise_for_status()

            item = resp.json()
            behaviors = [b.get("label", "") for b in item.get("behaviors", [])]
            score     = item.get("scores", {}).get("overall", {}).get("total", 0)

            if score >= 4:
                severity = "critical"
            elif score >= 3:
                severity = "high"
            elif score >= 2:
                severity = "medium"
            else:
                severity = "low"

            records.append({
                "id":            f"crowdsec_{ip.replace('.', '_')}",
                "ip":            ip,
                "behaviors":     behaviors,
                "country":       item.get("location", {}).get("country", ""),
                "as_name":       item.get("as_name", ""),
                "overall_score": score,
                "reputation":    item.get("reputation", ""),
                "first_seen":    item.get("history", {}).get("first_seen", ""),
                "last_seen":     item.get("history", {}).get("last_seen", ""),
                "ioc_type":      "ip",
                "ioc_value":     ip,
                "source":        "crowdsec",
                "severity":      severity,
                "confidence":    "high",
                "type":          "malicious_ip",
            })

            # Small delay to be polite to the API
            time.sleep(0.3)

        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 403:
                print(f"  Auth error — check your API key permissions")
                break
            continue

    print(f"Fetched {len(records)} CrowdSec records.")
    return records


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    records = fetch_crowdsec()
    if records:
        OUT_FILE.write_text(json.dumps(records, indent=2))
        print(f"Saved → {OUT_FILE}")
    else:
        print("No CrowdSec data saved.")


if __name__ == "__main__":
    main()
