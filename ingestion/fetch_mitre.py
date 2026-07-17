"""
ingestion/fetch_mitre.py
Fetches MITRE ATT&CK techniques from the public STIX API and saves them
as structured JSON chunks ready for embedding.
"""

import json
import requests
from pathlib import Path
from tqdm import tqdm

MITRE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
OUT_FILE = Path("data/raw/mitre_techniques.json")


def fetch_mitre() -> list[dict]:
    print("Downloading MITRE ATT&CK enterprise dataset...")
    resp = requests.get(MITRE_URL, timeout=60)
    resp.raise_for_status()
    bundle = resp.json()

    techniques = []
    for obj in tqdm(bundle["objects"], desc="Parsing"):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("x_mitre_deprecated") or obj.get("revoked"):
            continue

        technique_id = next(
            (ref["external_id"] for ref in obj.get("external_references", [])
             if ref.get("source_name") == "mitre-attack"),
            "UNKNOWN"
        )

        techniques.append({
            "id": obj["id"],
            "technique_id": technique_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "platforms": obj.get("x_mitre_platforms", []),
            "tactics": [
                phase["phase_name"]
                for phase in obj.get("kill_chain_phases", [])
            ],
            "source": "mitre_attack",
            "type": "technique",
        })

    print(f"Fetched {len(techniques)} techniques.")
    return techniques


def main():
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    techniques = fetch_mitre()
    OUT_FILE.write_text(json.dumps(techniques, indent=2))
    print(f"Saved → {OUT_FILE}")


if __name__ == "__main__":
    main()
