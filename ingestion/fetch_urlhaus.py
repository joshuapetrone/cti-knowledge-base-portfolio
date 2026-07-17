"""
ingestion/fetch_urlhaus.py
Fetches recent malware-distributing URLs from abuse.ch URLhaus.
Requires URLHAUS_API_KEY in .env (free at urlhaus.abuse.ch)
"""

import json
import os
import requests
from pathlib import Path
from tqdm import tqdm
from dotenv import load_dotenv

load_dotenv()

OUT_FILE = Path("data/raw/urlhaus.json")
API_URL  = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/"
API_KEY  = os.getenv("URLHAUS_API_KEY", "")


def fetch_urlhaus() -> list:
    if not API_KEY:
        print("  Warning: URLHAUS_API_KEY not set in .env")
        print("  Get a free key at https://urlhaus.abuse.ch")
        print("  Skipping URLhaus ingestion.")
        return []

    print("Fetching URLhaus malware URLs...")

    headers = {"Auth-Key": API_KEY}
    response = requests.get(
        API_URL,
        headers=headers,
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()

    urls = data.get("urls", [])
    records = []

    for item in tqdm(urls, desc="Parsing URLhaus"):
        records.append({
            "id":         item.get("id", ""),
            "url":        item.get("url", ""),
            "url_status": item.get("url_status", ""),
            "threat":     item.get("threat", ""),
            "tags":       item.get("tags") or [],
            "host":       item.get("host", ""),
            "date_added": item.get("date_added", ""),
            "reporter":   item.get("reporter", ""),
            "ioc_type":   "url",
            "ioc_value":  item.get("url", ""),
            "source":     "urlhaus",
            "severity":   "high",
            "confidence": "high",
            "type":       "malware_url",
        })

    print(f"Fetched {len(records)} URLhaus records.")
    return records


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    records = fetch_urlhaus()
    if records:
        OUT_FILE.write_text(json.dumps(records, indent=2))
        print(f"Saved → {OUT_FILE}")
    else:
        print("No URLhaus data saved.")


if __name__ == "__main__":
    main()
