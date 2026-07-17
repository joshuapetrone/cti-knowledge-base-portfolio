"""
storage/structured_store.py
SQLite structured storage for IOCs (with STIX 2.x normalization),
CVEs, MITRE techniques, uploaded files, and feed update history.
"""

import json
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path("data/cti_structured.db")


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS iocs (
            id                TEXT PRIMARY KEY,
            ioc_type          TEXT NOT NULL,
            ioc_value         TEXT NOT NULL,
            source            TEXT NOT NULL,
            severity          TEXT,
            confidence        TEXT,
            threat_type       TEXT,
            malware_name      TEXT,
            tags              TEXT,
            date_added        TEXT,
            last_seen         TEXT,
            extra             TEXT,
            stix_pattern      TEXT,
            stix_valid_from   TEXT,
            indicator_types   TEXT,
            kill_chain_phases TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mitre_techniques (
            technique_id  TEXT PRIMARY KEY,
            name          TEXT NOT NULL,
            description   TEXT,
            tactics       TEXT,
            platforms     TEXT,
            source        TEXT DEFAULT 'mitre_attack',
            date_added    TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cves (
            cve_id        TEXT PRIMARY KEY,
            description   TEXT,
            cvss_score    REAL,
            severity      TEXT,
            published     TEXT,
            last_modified TEXT,
            source        TEXT DEFAULT 'nvd',
            date_added    TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS uploaded_files (
            id            TEXT PRIMARY KEY,
            filename      TEXT NOT NULL,
            file_type     TEXT,
            file_size     INTEGER,
            upload_date   TEXT,
            char_count    INTEGER,
            ioc_count     INTEGER,
            iocs_json     TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS feed_updates (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            source        TEXT NOT NULL,
            update_time   TEXT NOT NULL,
            records_added INTEGER,
            notes         TEXT
        )
    """)

    conn.commit()
    conn.close()
    print("Database initialized.")


# ── STIX 2.x normalization helpers ────────────────────────────────────────

def build_stix_pattern(ioc_type: str, ioc_value: str) -> str:
    """
    Build a STIX 2.x indicator pattern from IOC type and value.
    Reference: https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
    """
    if not ioc_value:
        return ""

    patterns = {
        "ip":     f"[ipv4-addr:value = '{ioc_value}']",
        "ipv4":   f"[ipv4-addr:value = '{ioc_value}']",
        "ipv6":   f"[ipv6-addr:value = '{ioc_value}']",
        "url":    f"[url:value = '{ioc_value}']",
        "domain": f"[domain-name:value = '{ioc_value}']",
        "md5":    f"[file:hashes.MD5 = '{ioc_value}']",
        "sha1":   f"[file:hashes.'SHA-1' = '{ioc_value}']",
        "sha256": f"[file:hashes.'SHA-256' = '{ioc_value}']",
        "cve":    f"[vulnerability:name = '{ioc_value}']",
    }
    return patterns.get(ioc_type, f"[{ioc_type}:value = '{ioc_value}']")


def map_indicator_types(rec: dict) -> list:
    """
    Map an IOC record to STIX 2.x indicator_types vocabulary.
    """
    source   = rec.get("source", "").lower()
    rec_type = rec.get("type", "").lower()

    types = set()

    if "malware" in rec_type or source == "urlhaus":
        types.add("malicious-activity")
    if source == "blocklist.de" or rec.get("attack_type"):
        types.add("attribution")
        types.add("malicious-activity")
    if source == "crowdsec":
        types.add("malicious-activity")
        if rec.get("overall_score", 0) >= 4:
            types.add("compromised")
    if source == "otx":
        types.add("malicious-activity")
        if "phishing" in rec.get("threat", "").lower():
            types.add("anomalous-activity")

    return list(types) if types else ["unknown"]


def map_kill_chain(rec: dict) -> list:
    """
    Map IOC to MITRE ATT&CK kill chain phases (STIX 2.x compatible).
    """
    source   = rec.get("source", "").lower()
    rec_type = rec.get("type", "").lower()

    phases = []

    if "malware_url" in rec_type or source == "urlhaus":
        phases.append({
            "kill_chain_name": "mitre-attack",
            "phase_name": "delivery"
        })
    if source == "blocklist.de":
        phases.append({
            "kill_chain_name": "mitre-attack",
            "phase_name": "reconnaissance"
        })
    if source == "crowdsec":
        phases.append({
            "kill_chain_name": "mitre-attack",
            "phase_name": "initial-access"
        })

    return phases


# ── IOC operations ────────────────────────────────────────────────────────

def insert_iocs(records: list) -> int:
    """Insert IOCs with STIX 2.x normalized fields."""
    conn = get_connection()
    cursor = conn.cursor()
    inserted = 0

    for rec in records:
        try:
            ioc_type  = rec.get("ioc_type", "unknown")
            ioc_value = rec.get("ioc_value", "")
            stix_pattern         = build_stix_pattern(ioc_type, ioc_value)
            stix_indicator_types = map_indicator_types(rec)
            kill_chain           = map_kill_chain(rec)

            cursor.execute("""
                INSERT OR IGNORE INTO iocs
                (id, ioc_type, ioc_value, source, severity, confidence,
                 threat_type, malware_name, tags, date_added, last_seen,
                 extra, stix_pattern, stix_valid_from, indicator_types,
                 kill_chain_phases)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                rec.get("id", f"{rec.get('source','')}_{ioc_value}"),
                ioc_type,
                ioc_value,
                rec.get("source", ""),
                rec.get("severity", ""),
                rec.get("confidence", ""),
                rec.get("threat", rec.get("attack_type", "")),
                rec.get("malware_name", ""),
                json.dumps(rec.get("tags", [])),
                rec.get("date_added", datetime.now().isoformat()),
                rec.get("last_seen", ""),
                json.dumps({}),
                stix_pattern,
                rec.get("date_added", datetime.now().isoformat()),
                json.dumps(stix_indicator_types),
                json.dumps(kill_chain),
            ))
            if cursor.rowcount > 0:
                inserted += 1
        except Exception as e:
            print(f"  Warning: could not insert IOC — {e}")

    conn.commit()
    conn.close()
    return inserted


def get_iocs(ioc_type=None, source=None, severity=None, limit=200) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM iocs WHERE 1=1"
    params = []
    if ioc_type:
        query += " AND ioc_type = ?"
        params.append(ioc_type)
    if source:
        query += " AND source = ?"
        params.append(source)
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    query += " ORDER BY date_added DESC LIMIT ?"
    params.append(limit)
    cursor.execute(query, params)
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def insert_mitre_techniques(records: list) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    inserted = 0
    for rec in records:
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO mitre_techniques
                (technique_id, name, description, tactics, platforms, date_added)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                rec.get("technique_id", ""),
                rec.get("name", ""),
                rec.get("description", "")[:2000],
                json.dumps(rec.get("tactics", [])),
                json.dumps(rec.get("platforms", [])),
                datetime.now().isoformat(),
            ))
            if cursor.rowcount > 0:
                inserted += 1
        except Exception as e:
            print(f"  Warning: could not insert technique — {e}")
    conn.commit()
    conn.close()
    return inserted


def get_mitre_techniques(tactic=None, limit=100) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    if tactic:
        cursor.execute(
            "SELECT * FROM mitre_techniques WHERE tactics LIKE ? LIMIT ?",
            (f"%{tactic}%", limit)
        )
    else:
        cursor.execute("SELECT * FROM mitre_techniques LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def insert_cves(records: list) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    inserted = 0
    for rec in records:
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO cves
                (cve_id, description, cvss_score, severity,
                 published, last_modified, date_added)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                rec.get("id", ""),
                rec.get("description", "")[:2000],
                rec.get("cvss_score"),
                rec.get("severity", ""),
                rec.get("published", ""),
                rec.get("last_modified", ""),
                datetime.now().isoformat(),
            ))
            if cursor.rowcount > 0:
                inserted += 1
        except Exception as e:
            print(f"  Warning: could not insert CVE — {e}")
    conn.commit()
    conn.close()
    return inserted


def get_cves(severity=None, limit=100) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    if severity:
        cursor.execute(
            "SELECT * FROM cves WHERE severity = ? ORDER BY published DESC LIMIT ?",
            (severity.upper(), limit)
        )
    else:
        cursor.execute(
            "SELECT * FROM cves ORDER BY published DESC LIMIT ?", (limit,)
        )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def insert_uploaded_file(record: dict) -> None:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR IGNORE INTO uploaded_files
        (id, filename, file_type, file_size, upload_date,
         char_count, ioc_count, iocs_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record.get("id", ""),
        record.get("filename", ""),
        record.get("file_type", ""),
        record.get("file_size", 0),
        record.get("upload_date", datetime.now().isoformat()),
        record.get("char_count", 0),
        record.get("ioc_count", 0),
        json.dumps(record.get("iocs", {})),
    ))
    conn.commit()
    conn.close()


def get_uploaded_files() -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM uploaded_files ORDER BY upload_date DESC"
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def log_feed_update(source: str, records_added: int, notes: str = "") -> None:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO feed_updates (source, update_time, records_added, notes)
        VALUES (?, ?, ?, ?)
    """, (source, datetime.now().isoformat(), records_added, notes))
    conn.commit()
    conn.close()


def get_feed_summary(days: int = 7) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT source, SUM(records_added) as total_added,
               MAX(update_time) as last_updated
        FROM feed_updates
        WHERE update_time >= datetime('now', ?)
        GROUP BY source
        ORDER BY last_updated DESC
    """, (f"-{days} days",))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_last_update_per_source() -> dict:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT source, MAX(update_time) as last_updated
        FROM feed_updates GROUP BY source
    """)
    result = {row["source"]: row["last_updated"] for row in cursor.fetchall()}
    conn.close()
    return result


def get_feed_history(limit: int = 500) -> list:
    """Full run-by-run ingestion history (not aggregated), most recent first.
    This is the raw audit trail — every pipeline run that ever logged an
    update, as proof of ongoing, dated ingestion activity over time."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT source, update_time, records_added, notes
        FROM feed_updates
        ORDER BY update_time DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_freshness_report(threshold_hours: float = 48.0, sources: list = None) -> list:
    """PASS/FAIL freshness check per source, based on hours since that
    source's most recent logged ingestion. Used by scripts/check_freshness.py
    and by the Overview tab's live freshness panel."""
    if sources is None:
        sources = ["mitre", "nvd", "otx", "urlhaus", "blocklist", "crowdsec"]

    last_updated = get_last_update_per_source()
    now = datetime.now()
    report = []

    for source in sources:
        ts = last_updated.get(source)
        if not ts:
            report.append({
                "source": source, "last_updated": None,
                "hours_since": None, "status": "FAIL",
                "reason": "never ingested",
            })
            continue
        try:
            last_dt = datetime.fromisoformat(ts)
            hours_since = round((now - last_dt).total_seconds() / 3600, 1)
            status = "PASS" if hours_since <= threshold_hours else "FAIL"
            reason = "" if status == "PASS" else f"stale by {round(hours_since - threshold_hours, 1)}h"
            report.append({
                "source": source, "last_updated": ts,
                "hours_since": hours_since, "status": status,
                "reason": reason,
            })
        except ValueError:
            report.append({
                "source": source, "last_updated": ts,
                "hours_since": None, "status": "FAIL",
                "reason": "unparseable timestamp",
            })

    return report


def get_dashboard_stats() -> dict:
    conn = get_connection()
    cursor = conn.cursor()

    def count(table):
        cursor.execute(f"SELECT COUNT(*) as n FROM {table}")
        return cursor.fetchone()["n"]

    stats = {
        "total_iocs":       count("iocs"),
        "total_techniques": count("mitre_techniques"),
        "total_cves":       count("cves"),
        "total_uploads":    count("uploaded_files"),
        "feed_last_updated": get_last_update_per_source(),
    }
    conn.close()
    return stats


init_db()