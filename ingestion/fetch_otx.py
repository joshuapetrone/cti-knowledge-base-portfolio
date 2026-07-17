"""
ingestion/fetch_otx.py
Fetches recent threat pulses from AlienVault OTX and extracts indicators.
Each pulse contains multiple IOCs which are normalized into individual records.
Get your free API key at: https://otx.alienvault.com/api

IMPORTANT SCOPE NOTE: this uses the /pulses/subscribed endpoint, which OTX's
own API only returns pulses the authenticated account has personally
subscribed to — not a global feed of everything new on the OTX platform.
If an indicator you see in OTX's global search isn't showing up here, it's
very likely in a pulse this account isn't subscribed to. Fetch parameters
can't fix that; subscribing to more/broader pulse feeds on the OTX site
(Browse > subscribe) is the only way to widen what this endpoint can return.
"""

import json
import os
import requests
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tqdm import tqdm
from dotenv import load_dotenv

load_dotenv()

OTX_BASE     = "https://otx.alienvault.com/api/v1"
OTX_KEY      = os.getenv("OTX_API_KEY", "")
OUT_FILE     = Path("data/raw/otx_pulses.json")
PAGE_SIZE    = 50
MAX_PAGES    = 50    # safety ceiling only, not a target — pagination stops
                      # naturally when the API returns no further "next" page
DAYS_BACK    = 7      # only pull subscribed pulses modified in this window

OTX_TYPE_MAP = {
    "IPv4":      "ip",
    "IPv6":      "ip",
    "domain":    "domain",
    "hostname":  "domain",
    "URL":       "url",
    "FileHash-MD5":    "md5",
    "FileHash-SHA1":   "sha1",
    "FileHash-SHA256": "sha256",
    "CVE":       "cve",
    "email":     "email",
}


def fetch_otx() -> list:
    if not OTX_KEY:
        raise ValueError("OTX_API_KEY not set in .env")

    headers  = {"X-OTX-API-KEY": OTX_KEY}
    records  = []
    seen_ids = set()

    modified_since = (datetime.now(timezone.utc) - timedelta(days=DAYS_BACK)).strftime("%Y-%m-%dT%H:%M:%S.000")
    url = f"{OTX_BASE}/pulses/subscribed?limit={PAGE_SIZE}&page=1&modified_since={modified_since}"

    print(f"Fetching subscribed pulses modified since {modified_since[:10]}...")
    print("Note: this only covers pulses this OTX account is subscribed to, "
          "not every indicator published on OTX. Subscribe to more pulses on "
          "the OTX site to widen coverage.")

    total_pulses = None
    pulses_seen = 0

    with tqdm(total=MAX_PAGES, desc="Fetching OTX pulses") as pbar:
        for page in range(1, MAX_PAGES + 1):
            resp = requests.get(url, headers=headers, timeout=60)
            resp.raise_for_status()
            data = resp.json()

            if total_pulses is None:
                total_pulses = data.get("count", 0)
                print(f"{total_pulses} subscribed pulses modified in the last {DAYS_BACK} days.")

            for pulse in data.get("results", []):
                pulses_seen += 1
                pulse_name = pulse.get("name", "")
                pulse_tags = pulse.get("tags", [])
                pulse_malware = pulse.get("malware_families", [])
                threat_type = ", ".join(pulse_malware) if pulse_malware else "threat_pulse"

                for indicator in pulse.get("indicators", []):
                    otx_type   = indicator.get("type", "")
                    ioc_type   = OTX_TYPE_MAP.get(otx_type, "unknown")
                    ioc_value  = indicator.get("indicator", "")

                    if not ioc_value or ioc_type == "unknown":
                        continue

                    if pulse_malware or "malware" in (pulse_name or "").lower():
                        severity = "high"
                    elif "phishing" in (pulse_name or "").lower():
                        severity = "high"
                    elif "apt" in str(pulse_tags).lower() or "threat" in str(pulse_tags).lower():
                        severity = "high"
                    else:
                        severity = "medium"

                    # Build a unique ID using indicator ID + value (prevents duplicates)
                    unique_id = f"otx_{indicator.get('id', '')}_{ioc_value[:30].replace('.', '_').replace('/', '_').replace(':', '_')}"

                    if unique_id in seen_ids:
                        continue
                    seen_ids.add(unique_id)

                    records.append({
                        "id":         unique_id,
                        "ioc_type":   ioc_type,
                        "ioc_value":  ioc_value,
                        "source":     "otx",
                        "severity":   severity,
                        "confidence": "high",
                        "type":       "otx_indicator",
                        "threat":     threat_type,
                        "tags":       pulse_tags,
                        "pulse_name": pulse_name,
                        "date_added": indicator.get("created", ""),
                    })

            pbar.update(1)

            url = data.get("next")
            if not url:
                break

    if total_pulses is not None and pulses_seen < total_pulses:
        print(f"Note: only processed {pulses_seen} of {total_pulses} matching pulses "
              f"before hitting the {MAX_PAGES}-page safety ceiling. Raise MAX_PAGES to capture the rest.")

    print(f"Fetched {len(records)} unique OTX indicators.")
    return records


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    records = fetch_otx()
    OUT_FILE.write_text(json.dumps(records, indent=2))
    print(f"Saved \u2192 {OUT_FILE}")


if __name__ == "__main__":
    main()