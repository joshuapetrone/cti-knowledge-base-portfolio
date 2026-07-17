"""
scripts/run_pipeline.py
Runs all ingestion sources and builds the knowledge base.

Usage:
    python scripts/run_pipeline.py
    python scripts/run_pipeline.py --embed-only
    python scripts/run_pipeline.py --source mitre
"""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent


def run(cmd: list, label: str) -> bool:
    print(f"\n{'='*60}")
    print(f"  {label}")
    print(f"{'='*60}")
    result = subprocess.run([sys.executable] + cmd, cwd=ROOT)
    if result.returncode != 0:
        print(f"  ⚠  {label} failed (exit {result.returncode}) — continuing...")
        return False
    print(f"  ✓  {label} done")
    return True


SOURCES = {
    "mitre":     ("ingestion/fetch_mitre.py",            "Fetching MITRE ATT&CK"),
    "nvd":       ("ingestion/fetch_nvd.py",              "Fetching NVD CVEs"),
    "otx":       ("ingestion/fetch_otx.py",              "Fetching AlienVault OTX"),
    "urlhaus":   ("ingestion/fetch_urlhaus.py",          "Fetching URLhaus"),
    "blocklist": ("ingestion/fetch_blocklist.py",        "Fetching Blocklist.de"),
    "crowdsec":  ("ingestion/fetch_crowdsec.py",         "Fetching CrowdSec"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--embed-only", action="store_true",
        help="Skip fetching, only run embedding"
    )
    parser.add_argument(
        "--source", type=str, choices=list(SOURCES.keys()),
        help="Run one specific source only"
    )
    args = parser.parse_args()

    if not args.embed_only:
        if args.source:
            script, label = SOURCES[args.source]
            run([script], label)
        else:
            for script, label in SOURCES.values():
                run([script], label)

    run(["pipeline/embed_and_store.py"], "Embedding & storing in ChromaDB")

    print("\n✅ Pipeline complete!")
    print("   Start the app:  streamlit run app/streamlit_app.py\n")


if __name__ == "__main__":
    main()
