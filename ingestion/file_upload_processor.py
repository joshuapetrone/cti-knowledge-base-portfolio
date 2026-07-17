"""
ingestion/file_upload_processor.py
Extracts and cleans text from analyst-uploaded files.
Supports: PDF, DOCX, TXT, CSV, IOC lists.
Called by the Streamlit app when an analyst uploads a file.
"""

import hashlib
import json
import re
from datetime import datetime
from io import BytesIO
from pathlib import Path

import pandas as pd
import pdfplumber

try:
    from docx import Document as DocxDocument
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

UPLOAD_INDEX = Path("data/raw/uploaded_files.json")

IOC_PATTERNS = {
    "ipv4":   re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
    ),
    "url":    re.compile(r"https?://[^\s\"'<>]+"),
    "md5":    re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1":   re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "cve":    re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
}

EXCLUDED_IP_PREFIXES = ("10.", "192.168.", "172.16.", "127.", "0.", "255.")


def extract_iocs(text: str) -> dict:
    found = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = list(set(pattern.findall(text)))
        if ioc_type == "ipv4":
            matches = [m for m in matches
                       if not any(m.startswith(p) for p in EXCLUDED_IP_PREFIXES)]
        if matches:
            found[ioc_type] = matches[:200]
    return found


def extract_pdf(file_bytes: bytes) -> str:
    text_parts = []
    with pdfplumber.open(BytesIO(file_bytes)) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text()
            if page_text:
                text_parts.append(page_text)
    return "\n".join(text_parts)


def extract_docx(file_bytes: bytes) -> str:
    if not DOCX_AVAILABLE:
        raise ImportError("Run: pip install python-docx")
    doc = DocxDocument(BytesIO(file_bytes))
    return "\n".join(p.text for p in doc.paragraphs if p.text.strip())


def extract_txt(file_bytes: bytes) -> str:
    try:
        return file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return file_bytes.decode("latin-1", errors="ignore")


def extract_csv(file_bytes: bytes) -> str:
    try:
        df = pd.read_csv(BytesIO(file_bytes))
        rows = [", ".join(str(v) for v in row) for row in df.values]
        return "Columns: " + ", ".join(df.columns) + "\n" + "\n".join(rows)
    except Exception:
        return extract_txt(file_bytes)


def clean_text(text: str) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    text = re.sub(r" {3,}", "  ", text)
    text = re.sub(r"\n{4,}", "\n\n\n", text)
    return text.strip()


def process_file(file_bytes: bytes, filename: str) -> dict:
    ext = Path(filename).suffix.lower()

    if ext == ".pdf":
        raw_text = extract_pdf(file_bytes)
    elif ext in (".docx", ".doc"):
        raw_text = extract_docx(file_bytes)
    elif ext in (".txt", ".ioc", ".list"):
        raw_text = extract_txt(file_bytes)
    elif ext in (".csv", ".tsv"):
        raw_text = extract_csv(file_bytes)
    else:
        raw_text = extract_txt(file_bytes)

    text      = clean_text(raw_text)
    iocs      = extract_iocs(text)
    file_hash = hashlib.md5(file_bytes).hexdigest()

    return {
        "id":          file_hash,
        "filename":    filename,
        "file_type":   ext.lstrip("."),
        "file_size":   len(file_bytes),
        "upload_date": datetime.now().isoformat(),
        "text":        text,
        "char_count":  len(text),
        "iocs":        iocs,
        "ioc_count":   sum(len(v) for v in iocs.values()),
        "source":      "uploaded_file",
        "type":        "threat_report",
    }


def save_upload_record(record: dict) -> None:
    UPLOAD_INDEX.parent.mkdir(parents=True, exist_ok=True)
    existing = json.loads(UPLOAD_INDEX.read_text()) if UPLOAD_INDEX.exists() else []
    ids = {r["id"] for r in existing}
    if record["id"] not in ids:
        meta = {k: v for k, v in record.items() if k != "text"}
        existing.append(meta)
        UPLOAD_INDEX.write_text(json.dumps(existing, indent=2))
        print(f"  Saved upload record for: {record['filename']}")
    else:
        print(f"  File already indexed: {record['filename']}")


def load_upload_index() -> list:
    if not UPLOAD_INDEX.exists():
        return []
    return json.loads(UPLOAD_INDEX.read_text())
