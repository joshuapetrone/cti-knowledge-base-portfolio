"""
ingestion/fetch_blocklist.py
Fetches attack IP addresses from Blocklist.de by attack category.
No API key required. Free plain-text downloads.
"""

import json
import requests
from pathlib import Path
from tqdm import tqdm

OUT_FILE = Path("data/raw/blocklist.json")

FEEDS = {
    "ssh":    "https://lists.blocklist.de/lists/ssh.txt",
    "mail":   "https://lists.blocklist.de/lists/mail.txt",
    "apache": "https://lists.blocklist.de/lists/apache.txt",
    "imap":   "https://lists.blocklist.de/lists/imap.txt",
    "ftp":    "https://lists.blocklist.de/lists/ftp.txt",
    "sip":    "https://lists.blocklist.de/lists/sip.txt",
    "bots":   "https://lists.blocklist.de/lists/bots.txt",
}

MAX_PER_CATEGORY = 200


def fetch_category(name: str, url: str) -> list[dict]:
    try:
        response = requests.get(url, timeout=20)
        response.raise_for_status()
    except Exception as e:
        print(f"  Warning: could not fetch {name} — {e}")
        return []

    records = []
    lines = response.text.strip().splitlines()

    for line in lines[:MAX_PER_CATEGORY]:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        records.append({
            "id":          f"blocklist_{name}_{line.replace('.', '_')}",
            "ip":          line,
            "attack_type": name,
            "source":      "blocklist",
            "ioc_type":    "ip",
            "ioc_value":   line,
            "severity":    "medium",
            "confidence":  "medium",
            "type":        "attack_ip",
        })

    return records


def fetch_blocklist() -> list[dict]:
    all_records = []
    seen_ips = set()

    for name, url in tqdm(FEEDS.items(), desc="Fetching Blocklist.de"):
        records = fetch_category(name, url)
        for rec in records:
            if rec["ip"] not in seen_ips:
                seen_ips.add(rec["ip"])
                all_records.append(rec)

    print(f"Fetched {len(all_records)} unique Blocklist.de IPs.")
    return all_records


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    records = fetch_blocklist()
    OUT_FILE.write_text(json.dumps(records, indent=2))
    print(f"Saved → {OUT_FILE}")


if __name__ == "__main__":
    main()
