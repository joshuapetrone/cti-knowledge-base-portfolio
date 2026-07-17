"""
ingestion/fetch_nvd.py
Fetches the most recently published CVEs from the NVD REST API v2.
Includes retry logic for slow responses and for NVD's rate limiting.

NVD's public rate limit is 5 requests per rolling 30-second window without
an API key, or 50 requests per 30 seconds with one. A free key can be
requested at https://nvd.nist.gov/developers/request-an-api-key — set it
as NVD_API_KEY in your .env to fetch the full CVE window much faster.
"""

import json
import os
import time
import requests
from pathlib import Path
from datetime import datetime, timedelta
from tqdm import tqdm
from dotenv import load_dotenv

load_dotenv()

NVD_BASE    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
OUT_FILE    = Path("data/raw/nvd_cves.json")

RESULTS_PER_PAGE = 100
TOTAL_TO_FETCH   = 10000   # safety ceiling only — actual fetch target is the
                           # API's own totalResults, capped at this number.
                           # NVD publishes ~2,000-7,500+ CVEs per 30-day
                           # window depending on disclosure volume, so this
                           # needs real headroom, not a round guess.
DAYS_BACK        = 30
TIMEOUT          = 90      # NVD is often slow, give it 90 seconds
MAX_RETRIES      = 5       # 429s need more attempts than timeouts do

# Without a key, 5 req/30s is the hard limit — 7s keeps a safety margin.
# With a key, the limit is 50 req/30s — 0.7s is comfortably inside that.
REQUEST_DELAY = 0.7 if NVD_API_KEY else 7.0


def fetch_with_retry(params: dict) -> dict:
    """Fetch from NVD with retry logic for both slow responses and rate limiting."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    for attempt in range(MAX_RETRIES):
        try:
            resp = requests.get(NVD_BASE, params=params, headers=headers, timeout=TIMEOUT)
            if resp.status_code == 429:
                # Rate-limited. Respect Retry-After if NVD sends one,
                # otherwise back off well past the 30s rate window.
                retry_after = resp.headers.get("Retry-After")
                wait = int(retry_after) if retry_after and retry_after.isdigit() else 30 + (attempt * 15)
                if attempt < MAX_RETRIES - 1:
                    print(f"\n  Rate limited (429) — waiting {wait}s (attempt {attempt+2}/{MAX_RETRIES})...")
                    time.sleep(wait)
                    continue
                resp.raise_for_status()
            resp.raise_for_status()
            return resp.json()
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            if attempt < MAX_RETRIES - 1:
                wait = (attempt + 1) * 10
                print(f"\n  Timeout — retrying in {wait}s (attempt {attempt+2}/{MAX_RETRIES})...")
                time.sleep(wait)
            else:
                raise


def fetch_nvd() -> list:
    cves = []
    start = 0
    total_available = None
    fetch_target = TOTAL_TO_FETCH  # refined once we know the real total

    end_date   = datetime.utcnow()
    start_date = end_date - timedelta(days=DAYS_BACK)

    pub_start = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end   = end_date.strftime("%Y-%m-%dT%H:%M:%S.000")

    print(f"Fetching CVEs published between {pub_start[:10]} and {pub_end[:10]}...")
    if NVD_API_KEY:
        print("Using NVD API key (50 req/30s limit).")
    else:
        print("No NVD_API_KEY set — using the public rate limit (5 req/30s, slower). "
              "Get a free key at https://nvd.nist.gov/developers/request-an-api-key and add it to .env to speed this up.")

    with tqdm(total=TOTAL_TO_FETCH, desc="Fetching CVEs") as pbar:
        while start < fetch_target:
            params = {
                "startIndex":     start,
                "resultsPerPage": RESULTS_PER_PAGE,
                "pubStartDate":   pub_start,
                "pubEndDate":     pub_end,
            }

            try:
                data = fetch_with_retry(params)
            except Exception as e:
                print(f"\n  NVD API failed after retries: {e}")
                print("  Saving what we have so far...")
                break

            if total_available is None:
                # First page tells us how many CVEs actually exist in this
                # window. Fetch all of them (up to the safety ceiling)
                # instead of blindly stopping at a fixed guess — a fixed
                # cap silently drops real CVEs once NVD's daily volume
                # exceeds it, which it routinely does over a 30-day window.
                total_available = data.get("totalResults", 0)
                fetch_target = min(total_available, TOTAL_TO_FETCH)
                pbar.total = fetch_target
                pbar.refresh()
                if total_available > TOTAL_TO_FETCH:
                    print(f"\n  Note: {total_available} CVEs published in the last {DAYS_BACK} days, "
                          f"which is above the {TOTAL_TO_FETCH} safety ceiling. Fetching the first "
                          f"{TOTAL_TO_FETCH}; raise TOTAL_TO_FETCH or lower DAYS_BACK to capture all of them.")

            for item in data.get("vulnerabilities", []):
                cve = item["cve"]
                descriptions = cve.get("descriptions", [])
                english_desc = next(
                    (d["value"] for d in descriptions if d["lang"] == "en"),
                    ""
                )

                metrics = cve.get("metrics", {})
                cvss_data = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
                score = None
                severity = None
                if cvss_data:
                    cvss = cvss_data[0]["cvssData"]
                    score    = cvss.get("baseScore")
                    severity = cvss.get("baseSeverity")

                cves.append({
                    "id":            cve["id"],
                    "description":   english_desc,
                    "published":     cve.get("published", ""),
                    "last_modified": cve.get("lastModified", ""),
                    "cvss_score":    score,
                    "severity":      severity,
                    "source":        "nvd",
                    "type":          "cve",
                })

            fetched = len(data.get("vulnerabilities", []))
            pbar.update(fetched)
            start += fetched

            if fetched < RESULTS_PER_PAGE:
                break

            time.sleep(REQUEST_DELAY)

    cves.sort(key=lambda c: c.get("published", ""), reverse=True)
    print(f"Fetched {len(cves)} of {total_available or len(cves)} available CVEs in the window.")
    return cves


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    cves = fetch_nvd()
    if cves:
        OUT_FILE.write_text(json.dumps(cves, indent=2))
        print(f"Saved → {OUT_FILE}")
    else:
        print("No CVEs fetched.")


if __name__ == "__main__":
    main()