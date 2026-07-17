"""
app/streamlit_app.py
CTI Knowledge Base - Dark cybersecurity theme with natural-language search
"""

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import streamlit as st
from pipeline.query_engine import QueryEngine
from ingestion.file_upload_processor import process_file, save_upload_record
from storage.structured_store import (
    get_iocs, get_mitre_techniques, get_cves,
    get_uploaded_files, get_feed_summary,
    get_dashboard_stats, insert_uploaded_file,
    get_feed_history, get_freshness_report,
)

PROJECT_ROOT    = Path(__file__).parent.parent
PIPELINE_SCRIPT = PROJECT_ROOT / "scripts" / "run_pipeline.py"
LOG_FILE        = PROJECT_ROOT / "data" / "logs" / "last_pipeline_run.log"

st.set_page_config(
    page_title="CTI Knowledge Base",
    page_icon="🛡️",
    layout="wide",
)

_theme_css = (Path(__file__).parent / "assets" / "theme.css").read_text(encoding="utf-8")
st.markdown(f"<style>{_theme_css}</style>", unsafe_allow_html=True)

# ── Small reusable render helpers (visual-only, no data/logic here) ─────────
def eyebrow(text: str, mb: int = 12) -> None:
    st.markdown(
        f"<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;"
        f"text-transform:uppercase;letter-spacing:1px;margin-bottom:{mb}px;'>{text}</div>",
        unsafe_allow_html=True)

def results_caption(text: str) -> None:
    st.markdown(
        f"<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;margin-bottom:12px;'>{text}</div>",
        unsafe_allow_html=True)

def stat_card(label: str, value: str, sub: str, accent: str) -> None:
    st.markdown(f"""<div style='background:#11151f;border:1px solid #232838;border-top:2px solid {accent};border-radius:12px;padding:20px;'>
<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px;'>{label}</div>
<div style='font-family:Inter,sans-serif;font-size:32px;font-weight:800;color:{accent};line-height:1;margin-bottom:6px;'>{value}</div>
<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;'>{sub}</div>
</div>""", unsafe_allow_html=True)

def defang(value: str) -> str:
    if not value:
        return value
    value = value.replace("http://", "hxxp://")
    value = value.replace("https://", "hxxps://")
    value = value.replace(".", "[.]")
    return value

def refang(value: str) -> str:
    """Undoes common defanging conventions so a defanged search term still
    matches the raw (fanged) values stored in the database. Safe to run on
    already-fanged input too — none of these patterns occur in normal text."""
    if not value:
        return value
    value = value.replace("hxxps://", "https://")
    value = value.replace("hxxp://", "http://")
    value = value.replace("[.]", ".")
    value = value.replace("(.)", ".")
    value = value.replace("[dot]", ".")
    value = value.replace("[:]", ":")
    return value

def csv_download_button(records: list, filename: str, key: str, label: str = "⬇ Export to CSV") -> None:
    """Renders a download button for the given list of dict records. No-op if the list is empty."""
    if not records:
        return
    csv_bytes = pd.DataFrame(records).to_csv(index=False).encode("utf-8")
    st.download_button(label, data=csv_bytes, file_name=filename, mime="text/csv", key=key)

def run_pipeline_now() -> bool:
    """Runs scripts/run_pipeline.py (all 6 feeds + re-embed) as a subprocess. Returns success (bool).
    Forces UTF-8 on the child process's stdout/stderr regardless of the host
    console's codepage — on Windows, PowerShell/cmd often default to cp1252,
    which cannot encode characters some ingestion scripts print (e.g. arrows,
    warning symbols), and would otherwise crash the pipeline before it finishes.
    Raw output is written to LOG_FILE for troubleshooting rather than shown
    in the UI — a subprocess log dump doesn't belong in an analyst-facing
    frontend; the portal only ever shows a plain success/failure state."""
    child_env = os.environ.copy()
    child_env["PYTHONIOENCODING"] = "utf-8"
    child_env["PYTHONUTF8"] = "1"
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            [sys.executable, str(PIPELINE_SCRIPT)],
            cwd=str(PROJECT_ROOT),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=child_env, timeout=1200,
        )
        log = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
        LOG_FILE.write_text(log.strip(), encoding="utf-8")
        return result.returncode == 0
    except subprocess.TimeoutExpired as e:
        stdout = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        log = stdout + (("\n" + stderr) if stderr else "") + "\n\n\u23f1 Pipeline timed out after 20 minutes."
        LOG_FILE.write_text(log.strip(), encoding="utf-8")
        return False

feed_colors = {
    "mitre": "#2dd4bf", "nvd": "#fb923c",
    "otx": "#34d399", "blocklist": "#fbbf24",
    "urlhaus": "#7c8598", "crowdsec": "#7c8598",
}
sev_colors = {"critical": "#f43f5e", "high": "#fb923c", "medium": "#fbbf24", "low": "#34d399"}
sev_map = {"CRITICAL": "#f43f5e", "HIGH": "#fb923c", "MEDIUM": "#fbbf24", "LOW": "#34d399"}

@st.cache_resource(show_spinner="Loading knowledge base...")
def load_engine():
    return QueryEngine()

try:
    engine   = load_engine()
    kb_ready = True
except Exception as e:
    st.error(f"Could not load knowledge base: {e}")
    kb_ready = False

st.markdown("""
<div style='display:flex;align-items:center;gap:12px;margin-bottom:4px;'>
<div style='width:38px;height:38px;background:linear-gradient(135deg,#2dd4bf,#38bdf8);border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:20px;'>🛡️</div>
<div>
<div style='font-family:Inter,sans-serif;font-size:24px;font-weight:800;color:#e6e9f0;line-height:1.2;'>Cyberthreat Intelligence Knowledge Base</div>
<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;'>MITRE ATT&CK · NVD/CVE · AlienVault OTX · URLhaus · Blocklist.de · CrowdSec</div>
</div>
<div style='margin-left:auto;display:flex;align-items:center;gap:6px;'>
<div style='width:8px;height:8px;background:#34d399;border-radius:50%;'></div>
<span style='font-family:Inter,sans-serif;font-size:11px;color:#34d399;'>LIVE</span>
</div>
</div>
""", unsafe_allow_html=True)

tab_browse, tab_overview, tab_ioc, tab_cve, tab_mitre, tab_upload, tab_feed = st.tabs([
    "🧭 Navigate", "🖥️ Overview", "🎯 IOC Explorer", "🩹 CVE Explorer", "🔵 ATT&CK", "📁 Upload", "📊 Feed Log"
])

# ── TAB — NAVIGATE ────────────────────────────────────────────────────────────
# A real search bar over the ingested data — but it's a literal keyword
# lookup across what's already stored (IOCs, CVEs, techniques), not a
# question sent to the LLM. Below it: proof of what's newly ingested
# (per-source counts + timestamps) and the newest records themselves, plus
# a few one-click AI overviews that cover all sources, not just one.
if "browse_topic_idx"    not in st.session_state: st.session_state.browse_topic_idx    = None
if "pipeline_success"    not in st.session_state: st.session_state.pipeline_success     = None

with tab_browse:
    eyebrow("Navigate everything ingested from MITRE ATT&CK · NVD/CVE · OTX · URLhaus · Blocklist.de · CrowdSec · Uploaded reports", mb=10)

    nav_query = st.text_input(
        "Search ingested data",
        placeholder="Search by IOC value, CVE ID, technique ID/name, or keyword — e.g. 185.220, CVE-2025, T1566, ransomware",
        key="nav_search_query")

    with st.container(border=True):
        eyebrow("Filters", mb=8)
        fc1, fc2, fc3 = st.columns(3)
        with fc1:
            nav_source = st.selectbox("Source",
                ["all","mitre","nvd","otx","urlhaus","blocklist","crowdsec","uploaded_file"],
                format_func=lambda x: {
                    "all":"All sources","mitre":"MITRE ATT&CK","nvd":"NVD / CVE",
                    "otx":"AlienVault OTX","urlhaus":"URLhaus","blocklist":"Blocklist.de",
                    "crowdsec":"CrowdSec","uploaded_file":"Uploaded Reports",
                }[x], key="nav_source_filter")
        with fc2:
            nav_severity = st.selectbox("Severity",
                ["all","CRITICAL","HIGH","MEDIUM","LOW"], key="nav_severity_filter")
        with fc3:
            nav_ioc_type = st.selectbox("IOC Type",
                ["all","ip","url","domain","md5","sha256"], key="nav_ioc_type_filter")

    # ═══════════════ SEARCH MODE — literal lookup, no LLM call ═══════════════
    # This tab's whole point is searching *everything* ingested, so unlike the
    # Explorer tabs (which intentionally cap fetch size for a browsable list),
    # search pulls the full table before filtering — otherwise older records
    # outside the "most recent N" window would silently never be found.
    if nav_query.strip():
        q = refang(nav_query.strip().lower())
        st.markdown("<br>", unsafe_allow_html=True)
        eyebrow(f'Results for "{nav_query.strip()}"', mb=8)

        matched_iocs = [
            i for i in get_iocs(
                ioc_type=nav_ioc_type if nav_ioc_type != "all" else None,
                source=nav_source if nav_source != "all" else None,
                severity=nav_severity.lower() if nav_severity != "all" else None,
                limit=1_000_000)
            if q in i["ioc_value"].lower()
        ]
        matched_cves = [
            c for c in get_cves(
                severity=nav_severity.upper() if nav_severity != "all" else None,
                limit=1_000_000)
            if q in c["cve_id"].lower() or q in (c.get("description") or "").lower()
        ]
        matched_techniques = []
        if nav_source in ("all", "mitre"):
            matched_techniques = [
                t for t in get_mitre_techniques(limit=1_000_000)
                if q in t["technique_id"].lower() or q in t["name"].lower()
            ]

        total = len(matched_iocs) + len(matched_cves) + len(matched_techniques)
        if total == 0:
            st.info("No matches. Try a different keyword, or widen the filters above.")
        else:
            results_caption(f"{total} matches across IOCs, CVEs, and MITRE techniques")

            if matched_iocs:
                st.markdown("<div style='font-family:Inter,sans-serif;font-size:12px;font-weight:600;color:#e6e9f0;margin:10px 0 8px;'>IOCs</div>", unsafe_allow_html=True)
                for ioc in matched_iocs[:20]:
                    sev = ioc.get("severity","").lower()
                    sc  = sev_colors.get(sev, "#7c8598")
                    original_value = ioc["ioc_value"]
                    display_value  = defang(original_value) if ioc["ioc_type"].lower() in ("url","ip","domain") else original_value
                    date = ioc.get("date_added","")[:10] if ioc.get("date_added") else "unknown"

                    with st.expander(f"🔍  {ioc['ioc_type'].upper()}  ·  {display_value[:40]}  ·  {sev.upper() or 'N/A'}"):
                        st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Defanged Value (safe)</div>
<div style='color:#e6e9f0;background:#171c28;padding:8px 12px;border-radius:6px;margin-bottom:10px;word-break:break-all;'>{display_value}</div>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Original Value</div>
<div style='color:#fb923c;background:#171c28;padding:8px 12px;border-radius:6px;margin-bottom:10px;word-break:break-all;'>{original_value}</div>
<div style='display:flex;gap:12px;flex-wrap:wrap;margin-bottom:10px;'>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Type:</span> <span style='color:#2dd4bf;'>{ioc['ioc_type'].upper()}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Source:</span> <span style='color:#e6e9f0;'>{ioc['source']}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Severity:</span> <span style='color:{sc};font-weight:600;'>{sev.upper() or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Added:</span> <span style='color:#e6e9f0;'>{date}</span></div>
</div>
</div>""", unsafe_allow_html=True)

                        if ioc.get("threat_type"):
                            st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;margin-bottom:10px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Threat Type</div>
<div style='color:#fb923c;background:#171c28;padding:6px 10px;border-radius:6px;'>{ioc['threat_type']}</div>
</div>""", unsafe_allow_html=True)

                        st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;background:#34d39910;border:1px solid #34d39930;border-radius:8px;padding:10px 14px;'>
<div style='color:#34d399;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;font-weight:600;'>⚡ Suggested Actions</div>
<div style='color:#9aa4b8;line-height:1.7;'>• Block this {ioc['ioc_type'].upper()} at the firewall/proxy<br>• Search SIEM logs for connections<br>• Check EDR for related processes<br>• Add to watchlist</div>
</div>""", unsafe_allow_html=True)
                if len(matched_iocs) > 20:
                    st.caption(f"+{len(matched_iocs) - 20} more IOC matches — narrow with filters to see them.")

            if matched_cves:
                st.markdown("<div style='font-family:Inter,sans-serif;font-size:12px;font-weight:600;color:#e6e9f0;margin:16px 0 8px;'>CVEs</div>", unsafe_allow_html=True)
                for cve in matched_cves[:20]:
                    sev   = (cve.get("severity") or "").upper()
                    score = cve.get("cvss_score") or 0
                    sc    = sev_map.get(sev, "#7c8598")
                    desc  = cve.get("description") or "No description available."
                    published = cve.get("published","")[:10] if cve.get("published") else "N/A"

                    with st.expander(f"🔍  {cve['cve_id']}  ·  CVSS: {score or 'N/A'}  ·  {sev or 'N/A'}"):
                        st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Description</div>
<div style='color:#e6e9f0;background:#171c28;padding:10px 14px;border-radius:6px;margin-bottom:10px;line-height:1.6;'>{desc}</div>
<div style='display:flex;gap:12px;margin-bottom:10px;flex-wrap:wrap;'>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>CVSS:</span> <span style='color:{sc};font-weight:800;font-size:16px;'>{score or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Severity:</span> <span style='color:{sc};font-weight:600;'>{sev or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Published:</span> <span style='color:#e6e9f0;'>{published}</span></div>
</div>
<a href='https://nvd.nist.gov/vuln/detail/{cve['cve_id']}' target='_blank' style='color:#2dd4bf;text-decoration:none;background:#171c28;padding:6px 12px;border-radius:6px;display:inline-block;font-size:11px;border:1px solid #2dd4bf40;margin-bottom:10px;'>🔗 View on NVD →</a>
</div>""", unsafe_allow_html=True)

                        action_priority = "🔴 IMMEDIATE" if sev == "CRITICAL" else "🟠 HIGH" if sev == "HIGH" else "🟡 MEDIUM" if sev == "MEDIUM" else "🟢 LOW"
                        st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;margin-top:10px;background:#34d39910;border:1px solid #34d39930;border-radius:8px;padding:10px 14px;'>
<div style='color:#34d399;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;font-weight:600;'>⚡ Suggested Actions · Priority: {action_priority}</div>
<div style='color:#9aa4b8;line-height:1.7;'>• Check if affected software is deployed<br>• Review vendor advisory for patches<br>• Apply patches based on CVSS<br>• Add SIEM detection rules<br>• Document patching status</div>
</div>""", unsafe_allow_html=True)
                if len(matched_cves) > 20:
                    st.caption(f"+{len(matched_cves) - 20} more CVE matches — narrow with filters to see them.")

            if matched_techniques:
                st.markdown("<div style='font-family:Inter,sans-serif;font-size:12px;font-weight:600;color:#e6e9f0;margin:16px 0 8px;'>MITRE Techniques</div>", unsafe_allow_html=True)
                for t in matched_techniques[:20]:
                    with st.expander(f"{t['technique_id']} — {t['name']}"):
                        st.write(t.get("description","")[:500])
                        st.caption(f"Tactics: {t.get('tactics','')}")
                if len(matched_techniques) > 20:
                    st.caption(f"+{len(matched_techniques) - 20} more technique matches — narrow with filters to see them.")

    # ═══════════════ DEFAULT MODE — quick insights only ═════════════════════
    else:
        eyebrow("Quick insights — click to generate, covers every source", mb=8)

        # Generalized from the previous version — the "new indicators" topic no
        # longer hardcodes OTX; it pulls from whatever source filter is active
        # above (or all six sources if left on "All sources").
        topics = [
            {"label": "🦠  Ransomware — MITRE Techniques",             "query": "What MITRE techniques apply to ransomware?"},
            {"label": "🩹  Remote Code Execution — Critical CVEs",      "query": "Critical CVEs for remote code execution"},
            {"label": "📡  New Indicators This Week — All Sources",     "query": "What new indicators or IOCs were ingested this week across all sources?"},
        ]
        topic_cols = st.columns(3)
        for i, t in enumerate(topics):
            if topic_cols[i].button(t["label"], key=f"browse_topic_{i}", use_container_width=True):
                st.session_state.browse_topic_idx = i

        if st.session_state.browse_topic_idx is not None:
            if not kb_ready:
                st.error("Knowledge base not loaded.")
            else:
                topic = topics[st.session_state.browse_topic_idx]
                with st.spinner("Pulling together what's in the knowledge base..."):
                    summary, chunks = engine.answer(
                        topic["query"],
                        source_filter=nav_source if nav_source != "all" else None,
                        severity_filter=nav_severity if nav_severity != "all" else None,
                        ioc_type_filter=nav_ioc_type if nav_ioc_type != "all" else None,
                    )

                st.markdown("<br>", unsafe_allow_html=True)
                eyebrow(topic["label"], mb=8)
                st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:13px;color:#e6e9f0;background:#11151f;border:1px solid #232838;border-left:3px solid #2dd4bf;border-radius:8px;padding:16px 20px;line-height:1.7;'>{summary}</div>""", unsafe_allow_html=True)

                if chunks:
                    st.markdown("<br>", unsafe_allow_html=True)
                    eyebrow(f"Records this was built from · {len(chunks)} items", mb=8)
                    for c in chunks:
                        similarity_pct = round((1 - c.distance) * 100, 1)
                        label = f"📌 {c.source.upper()}"
                        if c.name:
                            label += f"  ·  {c.name}"
                        label += f"  ·  {similarity_pct}% match"
                        with st.expander(label):
                            st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;'>
<div style='display:flex;gap:12px;margin-bottom:10px;flex-wrap:wrap;'>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Source:</span> <span style='color:#2dd4bf;'>{c.source.upper()}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Item ID:</span> <span style='color:#e6e9f0;'>{c.name or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Similarity:</span> <span style='color:#34d399;font-weight:600;'>{similarity_pct}%</span></div>
</div>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Record content</div>
<div style='color:#e6e9f0;background:#171c28;padding:10px 14px;border-radius:6px;line-height:1.6;'>{c.text}</div>
</div>""", unsafe_allow_html=True)
                else:
                    st.caption("No underlying records were retrieved for this topic.")

# ── TAB — OVERVIEW ───────────────────────────────────────────────────────────
# KPI cards, feed health, and a compact "needs attention" glance.
# Everything deep-dives into its own explorer tab instead of piling up here.
with tab_overview:
    stats = get_dashboard_stats()

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        stat_card("Total IOCs", f"{stats['total_iocs']:,}", "IPs · URLs · Domains · Hashes", "#2dd4bf")
    with col2:
        stat_card("MITRE Techniques", f"{stats['total_techniques']:,}", "Enterprise ATT&CK v14", "#34d399")
    with col3:
        stat_card("CVEs", f"{stats['total_cves']:,}", "NVD · CVSS v3.1 scored", "#fb923c")
    with col4:
        stat_card("Uploaded Reports", f"{stats['total_uploads']:,}", "PDFs · DOCX · TXT · CSV", "#fbbf24")

    st.markdown("<br>", unsafe_allow_html=True)
    fstat_col1, fstat_col2 = st.columns([5, 1])
    with fstat_col1:
        eyebrow("Feed status", mb=12)
    with fstat_col2:
        refresh_clicked = st.button("🔄 Refresh Feeds Now", key="refresh_pipeline_btn", use_container_width=True)

    if refresh_clicked:
        with st.spinner("Fetching all six feeds and re-embedding — this can take several minutes..."):
            success = run_pipeline_now()
        st.session_state.pipeline_success = success
        if success:
            load_engine.clear()  # force a fresh QueryEngine so newly embedded data is visible
        st.rerun()

    if st.session_state.pipeline_success is not None:
        if st.session_state.pipeline_success:
            st.success("✓ Feeds refreshed — counts on this page reflect the latest data.")
        else:
            st.error("Pipeline finished with errors. Full log saved to data/logs/last_pipeline_run.log for troubleshooting.")

    feed_status = stats.get("feed_last_updated", {})
    if feed_status:
        cols = st.columns(len(feed_status))
        for i, (source, last_updated) in enumerate(feed_status.items()):
            color = feed_colors.get(source, "#7c8598")
            date  = last_updated[:10] if last_updated else "Never"
            badge = "✓ LIVE" if last_updated else "⚠ PENDING"
            badge_color = "#34d399" if last_updated else "#fbbf24"
            cols[i].markdown(f"""<div style='background:#11151f;border:1px solid #232838;border-left:3px solid {color};border-radius:8px;padding:12px;'>
<div style='font-family:Inter,sans-serif;font-size:12px;font-weight:600;color:{color};margin-bottom:4px;'>{source.upper()}</div>
<div style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;margin-bottom:6px;'>{date}</div>
<span style='font-family:Inter,sans-serif;font-size:10px;color:{badge_color};background:{badge_color}20;padding:2px 8px;border-radius:4px;'>{badge}</span>
</div>""", unsafe_allow_html=True)
    else:
        st.info("No feed data yet. Run `py -3.11 scripts/run_pipeline.py` first.")

    # ── Freshness check — the same PASS/FAIL test as scripts/check_freshness.py,
    # surfaced live so it can be shown on screen without opening a terminal.
    st.markdown("<br>", unsafe_allow_html=True)
    eyebrow("Freshness check · 48h threshold", mb=12)
    freshness = get_freshness_report(threshold_hours=48.0)
    fresh_cols = st.columns(len(freshness))
    for i, row in enumerate(freshness):
        ok = row["status"] == "PASS"
        color = "#34d399" if ok else "#f43f5e"
        hours_label = f"{row['hours_since']}h ago" if row["hours_since"] is not None else "never"
        fresh_cols[i].markdown(f"""<div style='background:#11151f;border:1px solid #232838;border-radius:8px;padding:10px;text-align:center;'>
<div style='font-family:Inter,sans-serif;font-size:11px;font-weight:600;color:#e6e9f0;margin-bottom:6px;'>{row['source'].upper()}</div>
<div style='font-family:Inter,sans-serif;font-size:10px;color:{color};font-weight:700;margin-bottom:4px;'>{'✓ PASS' if ok else '✗ FAIL'}</div>
<div style='font-family:Inter,sans-serif;font-size:10px;color:#7c8598;'>{hours_label}</div>
</div>""", unsafe_allow_html=True)
    all_fresh = all(r["status"] == "PASS" for r in freshness)
    if not all_fresh:
        st.caption("Run `python scripts/check_freshness.py` for a printable pass/fail report, or click Refresh Feeds Now above to update stale sources.")

# ── TAB — IOC EXPLORER ───────────────────────────────────────────────────────
with tab_ioc:
    with st.container(border=True):
        eyebrow("Filters", mb=8)
        fc1, fc2, fc3, fc4 = st.columns(4)
        with fc1:
            ft = st.selectbox("Type", ["all","ip","url","domain","md5","sha256"], key="ioc_type_filter")
        with fc2:
            fs = st.selectbox("Source", ["all","otx","urlhaus","blocklist","crowdsec","uploaded_file"], key="ioc_source_filter")
        with fc3:
            fv = st.selectbox("Severity", ["all","critical","high","medium","low"], key="ioc_severity_filter")
        with fc4:
            show_n = st.select_slider("Show", options=[10,25,50,100], value=25, key="ioc_limit_filter")

    iocs = get_iocs(
        ioc_type=ft if ft!="all" else None,
        source=fs if fs!="all" else None,
        severity=fv if fv!="all" else None,
        limit=200)

    if iocs:
        results_caption(f"Showing {min(show_n, len(iocs))} of {len(iocs)} matching records · <span style='color:#34d399;'>defanged</span> · <span style='color:#2dd4bf;'>click for details</span>")
        csv_download_button(iocs[:show_n], "iocs_export.csv", key="ioc_csv_export")

        for ioc in iocs[:show_n]:
            sev = ioc.get("severity","").lower()
            sc  = sev_colors.get(sev, "#7c8598")
            original_value = ioc['ioc_value']
            display_value  = defang(original_value) if ioc['ioc_type'].lower() in ('url', 'ip', 'domain') else original_value

            with st.expander(f"🔍  {ioc['ioc_type'].upper()}  ·  {display_value[:40]}  ·  {sev.upper() or 'N/A'}"):
                st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Defanged Value (safe)</div>
<div style='color:#e6e9f0;background:#171c28;padding:8px 12px;border-radius:6px;margin-bottom:10px;word-break:break-all;'>{display_value}</div>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Original Value</div>
<div style='color:#fb923c;background:#171c28;padding:8px 12px;border-radius:6px;margin-bottom:10px;word-break:break-all;'>{original_value}</div>
<div style='display:flex;gap:12px;margin-bottom:10px;'>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Type:</span> <span style='color:#2dd4bf;'>{ioc['ioc_type'].upper()}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Source:</span> <span style='color:#e6e9f0;'>{ioc['source']}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Severity:</span> <span style='color:{sc};font-weight:600;'>{sev.upper() or 'N/A'}</span></div>
</div>
</div>""", unsafe_allow_html=True)

                if ioc.get('threat_type'):
                    st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;margin-bottom:10px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Threat Type</div>
<div style='color:#fb923c;background:#171c28;padding:6px 10px;border-radius:6px;'>{ioc['threat_type']}</div>
</div>""", unsafe_allow_html=True)

                st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;background:#34d39910;border:1px solid #34d39930;border-radius:8px;padding:10px 14px;'>
<div style='color:#34d399;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;font-weight:600;'>⚡ Suggested Actions</div>
<div style='color:#9aa4b8;line-height:1.7;'>• Block this {ioc['ioc_type'].upper()} at the firewall/proxy<br>• Search SIEM logs for connections<br>• Check EDR for related processes<br>• Add to watchlist</div>
</div>""", unsafe_allow_html=True)
    else:
        st.info("No IOCs match these filters. Try widening the Type, Source, or Severity filter above.")

# ── TAB — CVE EXPLORER ───────────────────────────────────────────────────────
with tab_cve:
    with st.container(border=True):
        eyebrow("Filters", mb=8)
        fc1, fc2, fc3 = st.columns(3)
        with fc1:
            cs = st.selectbox("Severity", ["all","CRITICAL","HIGH","MEDIUM","LOW"], key="cve_severity_filter")
        with fc2:
            min_score = st.slider("Min CVSS score", 0.0, 10.0, 0.0, 0.5, key="cve_score_filter")
        with fc3:
            show_n = st.select_slider("Show", options=[10,25,50,100], value=25, key="cve_limit_filter")

    cves = get_cves(severity=cs if cs!="all" else None, limit=200)
    cves_sorted = sorted(cves, key=lambda c: c.get("cvss_score") or 0, reverse=True)
    cves_filtered = [c for c in cves_sorted if (c.get("cvss_score") or 0) >= min_score]

    if cves_filtered:
        results_caption(f"Showing {min(show_n, len(cves_filtered))} of {len(cves_filtered)} matching CVEs · <span style='color:#2dd4bf;'>sorted by CVSS · click for details</span>")
        csv_download_button(cves_filtered[:show_n], "cves_export.csv", key="cve_csv_export")

        for cve in cves_filtered[:show_n]:
            sev   = (cve.get("severity") or "").upper()
            score = cve.get("cvss_score") or 0
            sc    = sev_map.get(sev, "#7c8598")
            desc  = cve.get("description") or "No description available."
            published = cve.get("published","")[:10] if cve.get("published") else "N/A"

            with st.expander(f"🔍  {cve['cve_id']}  ·  CVSS: {score or 'N/A'}  ·  {sev or 'N/A'}"):
                st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;'>
<div style='color:#7c8598;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;'>Description</div>
<div style='color:#e6e9f0;background:#171c28;padding:10px 14px;border-radius:6px;margin-bottom:10px;line-height:1.6;'>{desc}</div>
<div style='display:flex;gap:12px;margin-bottom:10px;flex-wrap:wrap;'>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>CVSS:</span> <span style='color:{sc};font-weight:800;font-size:16px;'>{score or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Severity:</span> <span style='color:{sc};font-weight:600;'>{sev or 'N/A'}</span></div>
<div><span style='color:#7c8598;font-size:10px;text-transform:uppercase;'>Published:</span> <span style='color:#e6e9f0;'>{published}</span></div>
</div>
<a href='https://nvd.nist.gov/vuln/detail/{cve['cve_id']}' target='_blank' style='color:#2dd4bf;text-decoration:none;background:#171c28;padding:6px 12px;border-radius:6px;display:inline-block;font-size:11px;border:1px solid #2dd4bf40;margin-bottom:10px;'>🔗 View on NVD →</a>
</div>""", unsafe_allow_html=True)

                action_priority = "🔴 IMMEDIATE" if sev == "CRITICAL" else "🟠 HIGH" if sev == "HIGH" else "🟡 MEDIUM" if sev == "MEDIUM" else "🟢 LOW"
                st.markdown(f"""<div style='font-family:Inter,sans-serif;font-size:11px;margin-top:10px;background:#34d39910;border:1px solid #34d39930;border-radius:8px;padding:10px 14px;'>
<div style='color:#34d399;font-size:10px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;font-weight:600;'>⚡ Suggested Actions · Priority: {action_priority}</div>
<div style='color:#9aa4b8;line-height:1.7;'>• Check if affected software is deployed<br>• Review vendor advisory for patches<br>• Apply patches based on CVSS<br>• Add SIEM detection rules<br>• Document patching status</div>
</div>""", unsafe_allow_html=True)
    else:
        st.info("No CVEs match these filters. Try lowering the minimum CVSS score or widening the Severity filter above.")

# ── TAB — ATT&CK TECHNIQUES ──────────────────────────────────────────────────
with tab_mitre:
    with st.container(border=True):
        eyebrow("Filters", mb=8)
        fc1, fc2, fc3 = st.columns([1, 2, 1])
        with fc1:
            tactic = st.selectbox("Tactic", [
                "all","initial-access","execution","persistence",
                "privilege-escalation","defense-evasion","credential-access",
                "discovery","lateral-movement","collection",
                "command-and-control","exfiltration","impact"], key="mitre_tactic_filter")
        with fc2:
            search = st.text_input("Search name or technique ID", placeholder="e.g. phishing, T1566", key="mitre_search_filter")
        with fc3:
            show_n = st.select_slider("Show", options=[10,25,50], value=25, key="mitre_limit_filter")

    techniques = get_mitre_techniques(
        tactic=tactic if tactic!="all" else None, limit=100)

    if search:
        q = search.lower().strip()
        techniques = [t for t in techniques if q in t['technique_id'].lower() or q in t['name'].lower()]

    if techniques:
        results_caption(f"Showing {min(show_n, len(techniques))} of {len(techniques)} matching techniques")
        for t in techniques[:show_n]:
            with st.expander(f"{t['technique_id']} — {t['name']}"):
                st.write(t.get("description","")[:500])
                st.caption(f"Tactics: {t.get('tactics','')}")
    else:
        st.info("No techniques match these filters. Try a different tactic or search term.")

# ── TAB — UPLOAD REPORT ──────────────────────────────────────────────────────
with tab_upload:
    eyebrow("Upload Threat Intelligence Reports", mb=16)

    uploaded = st.file_uploader(
        "Drop a file here — PDF, DOCX, TXT, CSV",
        type=["pdf","docx","txt","csv","ioc"])

    if uploaded:
        with st.spinner(f"Processing {uploaded.name}..."):
            file_bytes = uploaded.read()
            record     = process_file(file_bytes, uploaded.name)
            text_dir   = Path("data/raw/uploads")
            text_dir.mkdir(parents=True, exist_ok=True)
            (text_dir / f"{record['id']}.txt").write_text(record["text"], encoding="utf-8")
            save_upload_record(record)
            insert_uploaded_file(record)

        st.success(f"✓ {uploaded.name} processed successfully")

        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Characters", f"{record['char_count']:,}")
        c2.metric("IOCs found",  record["ioc_count"])
        c3.metric("File type",   record["file_type"].upper())
        c4.metric("File size",   f"{record['file_size']/1024:.1f} KB")

        if record["iocs"]:
            for ioc_type, values in record["iocs"].items():
                with st.expander(f"{ioc_type.upper()} — {len(values)} found"):
                    st.write(", ".join(values[:50]))

    st.markdown("<br>", unsafe_allow_html=True)
    uploads = get_uploaded_files()
    if uploads:
        with st.expander(f"📂 Previously uploaded ({len(uploads)})", expanded=False):
            for f in uploads:
                st.markdown(f"**📄 {f['filename']}** — {f['upload_date'][:10] if f['upload_date'] else 'unknown'}")
                c1,c2,c3 = st.columns(3)
                c1.metric("IOCs", f["ioc_count"])
                c2.metric("Chars", f"{f['char_count']:,}")
                c3.metric("Type", f["file_type"].upper())
                st.divider()
    else:
        st.info("No files uploaded yet.")

# ── TAB — FEED LOG ────────────────────────────────────────────────────────────
with tab_feed:
    with st.container(border=True):
        eyebrow("Filters", mb=8)
        fc1, fc2 = st.columns([2, 1])
        with fc1:
            days = st.radio("Time period", [7,14,30,90],
                format_func=lambda x: f"Last {x} days", horizontal=True, key="feed_days_filter")

        feed_log_all = get_feed_summary(days=days)
        available_sources = sorted({e['source'] for e in feed_log_all}) if feed_log_all else []
        with fc2:
            src_filter = st.selectbox("Source", ["all"] + available_sources,
                format_func=lambda x: "All sources" if x == "all" else x.upper(),
                key="feed_source_filter")

    if st.button("Generate Summary", type="primary"):
        with st.spinner("Generating..."):
            if kb_ready:
                summary = engine.ioc_summary(days=days)
                st.markdown(summary)
            else:
                st.error("Knowledge base not loaded.")

    feed_log = [e for e in feed_log_all if src_filter == "all" or e['source'] == src_filter]
    if feed_log:
        for entry in feed_log:
            color = feed_colors.get(entry['source'], "#7c8598")
            st.markdown(f"""<div style='background:#11151f;border:1px solid #232838;border-left:3px solid {color};border-radius:8px;padding:12px 16px;margin-bottom:8px;display:flex;align-items:center;justify-content:space-between;'>
<span style='font-family:Inter,sans-serif;font-size:13px;font-weight:600;color:{color};'>{entry['source'].upper()}</span>
<span style='font-family:Inter,sans-serif;font-size:12px;color:#e6e9f0;'>{entry['total_added']} records added</span>
<span style='font-family:Inter,sans-serif;font-size:11px;color:#7c8598;'>Last: {entry['last_updated'][:10] if entry['last_updated'] else 'unknown'}</span>
</div>""", unsafe_allow_html=True)
    else:
        st.info(f"No updates in the last {days} days for this source filter.")

    # ── Ingestion history — a growing audit trail, not just a snapshot ───────
    # Proof that ingestion has actually been happening over time: every
    # logged pipeline run, individually, not aggregated into one number.
    st.markdown("<br>", unsafe_allow_html=True)
    eyebrow("Ingestion history · audit trail of every logged pipeline run", mb=12)

    history = get_feed_history(limit=500)
    history_filtered = [h for h in history if src_filter == "all" or h["source"] == src_filter]

    if history_filtered:
        results_caption(f"{len(history_filtered)} logged runs" + ("" if src_filter == "all" else f" for {src_filter.upper()}"))

        chart_df = pd.DataFrame(history_filtered)
        chart_df["update_time"] = pd.to_datetime(chart_df["update_time"], errors="coerce")
        chart_df = chart_df.dropna(subset=["update_time"]).sort_values("update_time")
        if not chart_df.empty:
            st.bar_chart(chart_df.set_index("update_time")["records_added"])

        csv_download_button(history_filtered, "ingestion_history.csv", key="ingestion_history_csv_export")

        table_df = pd.DataFrame(history_filtered)[["source", "update_time", "records_added", "notes"]]
        table_df.columns = ["Source", "Timestamp", "Records Added", "Notes"]
        st.dataframe(table_df, use_container_width=True, hide_index=True)
    else:
        st.info("No ingestion runs logged yet. Run the pipeline at least once to start building this history.")