"""
pipeline/embed_and_store.py
Reads all raw JSON from ingestion sources, chunks text,
embeds with OpenAI, and stores in ChromaDB.
Compatible with openai==0.28 and chromadb==0.4.24
"""

import json
import os
import sys
import time
from pathlib import Path

import chromadb
from chromadb.utils import embedding_functions
from dotenv import load_dotenv
from tqdm import tqdm

sys.path.insert(0, str(Path(__file__).parent.parent))
from storage.structured_store import (
    insert_iocs,
    insert_mitre_techniques,
    insert_cves,
    insert_uploaded_file,
    log_feed_update,
)

load_dotenv()

OPENAI_API_KEY  = os.getenv("OPENAI_API_KEY")
CHROMA_PATH     = os.getenv("CHROMA_PATH", "./data/chroma_db")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small")
CHUNK_SIZE      = 500
BATCH_SIZE      = 100

RAW_FILES = {
    "mitre":     Path("data/raw/mitre_techniques.json"),
    "nvd":       Path("data/raw/nvd_cves.json"),
    "otx":       Path("data/raw/otx_pulses.json"),
    "urlhaus":   Path("data/raw/urlhaus.json"),
    "blocklist": Path("data/raw/blocklist.json"),
    "crowdsec":  Path("data/raw/crowdsec.json"),
}

UPLOAD_INDEX = Path("data/raw/uploaded_files.json")


def chunk_text(text: str, size: int = CHUNK_SIZE) -> list:
    words  = text.split()
    chunks = []
    step   = max(1, size // 5)
    for i in range(0, len(words), step):
        chunk = " ".join(words[i:i + size])
        if chunk:
            chunks.append(chunk)
        if i + size >= len(words):
            break
    return chunks or [text]


def build_text(source: str, rec: dict) -> str:
    if source == "mitre":
        return (
            f"Technique: {rec['name']} ({rec['technique_id']})\n"
            f"Tactics: {', '.join(rec.get('tactics', []))}\n"
            f"Platforms: {', '.join(rec.get('platforms', []))}\n"
            f"{rec.get('description', '')}"
        )
    elif source == "nvd":
        return (
            f"CVE: {rec['id']}\n"
            f"Severity: {rec.get('severity', 'N/A')} "
            f"(CVSS: {rec.get('cvss_score', 'N/A')})\n"
            f"{rec.get('description', '')}"
        )
    elif source == "otx":
        return (
            f"Threat Pulse: {rec.get('name', '')}\n"
            f"Tags: {', '.join(rec.get('tags', []))}\n"
            f"Malware: {', '.join(rec.get('malware_families', []))}\n"
            f"{rec.get('description', '')}"
        )
    elif source == "urlhaus":
        return (
            f"Malware URL: {rec.get('url', '')}\n"
            f"Host: {rec.get('host', '')}\n"
            f"Threat: {rec.get('threat', '')}\n"
            f"Status: {rec.get('url_status', '')}\n"
            f"Tags: {', '.join(rec.get('tags', []))}"
        )
    elif source == "blocklist":
        return (
            f"Attack IP: {rec.get('ip', '')}\n"
            f"Attack Type: {rec.get('attack_type', '')}\n"
            f"Source: Blocklist.de"
        )
    elif source == "crowdsec":
        return (
            f"Malicious IP: {rec.get('ip', '')}\n"
            f"Country: {rec.get('country', '')}\n"
            f"Behaviors: {', '.join(rec.get('behaviors', []))}\n"
            f"Score: {rec.get('overall_score', '')}"
        )
    elif source == "uploaded_file":
        return rec.get("text", "")
    return json.dumps(rec)


def build_documents(source: str, records: list):
    ids, texts, metas = [], [], []
    for rec in records:
        full_text = build_text(source, rec)
        for i, chunk in enumerate(chunk_text(full_text)):
            chunk_id = f"{source}_{rec.get('id', str(i))}_{i}"
            meta = {
                "source":  source,
                "type":    rec.get("type", source),
                "item_id": str(rec.get("id", "")),
                "name":    str(rec.get("name") or rec.get("filename") or rec.get("id", "")),
            }
            if source == "nvd" and rec.get("severity"):
                meta["severity"] = rec["severity"]
            if source in ("blocklist", "crowdsec", "urlhaus"):
                meta["ioc_type"] = rec.get("ioc_type", "")
                meta["severity"] = rec.get("severity", "")
            ids.append(chunk_id)
            texts.append(chunk)
            metas.append(meta)
    return ids, texts, metas


def main():
    print("Initialising ChromaDB...")
    client = chromadb.PersistentClient(path=CHROMA_PATH)
    embed_fn = embedding_functions.OpenAIEmbeddingFunction(
        api_key=OPENAI_API_KEY,
        model_name=EMBEDDING_MODEL,
    )
    collection = client.get_or_create_collection(
        name="cti_knowledge_base",
        embedding_function=embed_fn,
        metadata={"hnsw:space": "cosine"},
    )

    for source, path in RAW_FILES.items():
        if not path.exists():
            print(f"  Skipping {source} — {path} not found.")
            continue

        print(f"\nProcessing {source}...")
        records = json.loads(path.read_text())

        if source == "mitre":
            n = insert_mitre_techniques(records)
        elif source == "nvd":
            n = insert_cves(records)
        elif source in ("otx", "urlhaus", "blocklist", "crowdsec"):
            n = insert_iocs(records)
        else:
            n = 0

        log_feed_update(source, n)
        print(f"  Saved {n} records to SQLite.")

        ids, texts, metas = build_documents(source, records)
        for i in tqdm(range(0, len(ids), BATCH_SIZE), desc=f"Embedding {source}"):
            collection.upsert(
                ids=ids[i:i + BATCH_SIZE],
                documents=texts[i:i + BATCH_SIZE],
                metadatas=metas[i:i + BATCH_SIZE],
            )
            time.sleep(0.05)

    if UPLOAD_INDEX.exists():
        print("\nProcessing uploaded files...")
        uploads = json.loads(UPLOAD_INDEX.read_text())
        for rec in uploads:
            insert_uploaded_file(rec)
            text_path = Path(f"data/raw/uploads/{rec['id']}.txt")
            if text_path.exists():
                rec["text"] = text_path.read_text()
                ids, texts, metas = build_documents("uploaded_file", [rec])
                for i in tqdm(range(0, len(ids), BATCH_SIZE),
                              desc=f"Embedding {rec.get('filename', '')}"):
                    collection.upsert(
                        ids=ids[i:i + BATCH_SIZE],
                        documents=texts[i:i + BATCH_SIZE],
                        metadatas=metas[i:i + BATCH_SIZE],
                    )

    count = collection.count()
    print(f"\n✅ Done! ChromaDB has {count} chunks total.")


if __name__ == "__main__":
    main()