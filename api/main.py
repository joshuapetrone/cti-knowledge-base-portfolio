"""
api/main.py
FastAPI backend that powers the floating chat popup
and will serve the Android mobile app.

Run with:
    py -3.11 -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload

Endpoints:
    POST /chat          — ask a question, get an AI answer
    GET  /iocs          — get recent IOCs
    GET  /stats         — get dashboard stats
    GET  /feed-summary  — get feed update summary
    POST /upload        — upload a threat report file
    GET  /health        — health check
"""

import sys
import os
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

from pipeline.query_engine import QueryEngine
from storage.structured_store import (
    get_iocs,
    get_dashboard_stats,
    get_feed_summary,
    insert_uploaded_file,
)
from ingestion.file_upload_processor import process_file, save_upload_record

# ── App setup ─────────────────────────────────────────────────────────────
app = FastAPI(
    title="CTI Knowledge Base API",
    description="API for the Cyberthreat Intelligence Knowledge Base",
    version="1.0.0",
)

# Allow requests from Android app and Streamlit
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load engine once at startup
engine = None

@app.on_event("startup")
def startup():
    global engine
    try:
        engine = QueryEngine()
        print("✅ Query engine loaded successfully")
    except Exception as e:
        print(f"❌ Could not load query engine: {e}")


# ── Request / Response models ──────────────────────────────────────────────

class ChatRequest(BaseModel):
    query: str
    source_filter: Optional[str] = None
    severity_filter: Optional[str] = None

class ChatResponse(BaseModel):
    answer: str
    sources: list
    query_type: str

class IOCResponse(BaseModel):
    iocs: list
    total: int

class StatsResponse(BaseModel):
    total_iocs: int
    total_techniques: int
    total_cves: int
    total_uploads: int
    feed_last_updated: dict


# ── Endpoints ──────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    """Health check — use this to verify the API is running."""
    return {
        "status": "ok",
        "engine_loaded": engine is not None,
        "version": "1.0.0"
    }


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest):
    """
    Main chatbot endpoint.
    Accepts a plain English question and returns a cited AI answer.

    Example request:
        { "query": "What MITRE techniques apply to ransomware?" }

    Example response:
        {
            "answer": "Ransomware typically uses T1486...",
            "sources": [{"source": "mitre", "name": "T1486"}],
            "query_type": "mitre"
        }
    """
    if not engine:
        raise HTTPException(
            status_code=503,
            detail="Knowledge base not loaded. Run the pipeline first."
        )

    query = request.query.lower()

    # Detect query type
    if any(kw in query for kw in ["mitre", "technique", "tactic", "ttp", "att&ck"]):
        query_type = "mitre"
        answer, chunks = engine.mitre_mapping(request.query)
    elif any(kw in query for kw in ["new ioc", "this week", "latest ioc",
                                     "recent indicator", "feed update",
                                     "what came in"]):
        query_type = "feed_summary"
        answer = engine.ioc_summary(days=7)
        chunks = []
    else:
        query_type = "general"
        answer, chunks = engine.answer(
            request.query,
            source_filter=request.source_filter,
            severity_filter=request.severity_filter,
        )

    # Build sources list for the response
    sources = [
        {
            "source": c.source,
            "name":   c.name,
            "relevance": round(1 - c.distance, 2),
        }
        for c in chunks
    ] if chunks else []

    return ChatResponse(
        answer=answer,
        sources=sources,
        query_type=query_type,
    )


@app.get("/iocs", response_model=IOCResponse)
def get_iocs_endpoint(
    ioc_type: Optional[str] = None,
    source:   Optional[str] = None,
    severity: Optional[str] = None,
    limit:    int = 50,
):
    """
    Get IOCs from the knowledge base with optional filters.

    Example:
        GET /iocs?ioc_type=ip&source=blocklist&limit=20
    """
    iocs = get_iocs(
        ioc_type=ioc_type,
        source=source,
        severity=severity,
        limit=limit,
    )
    return IOCResponse(iocs=iocs, total=len(iocs))


@app.get("/stats", response_model=StatsResponse)
def get_stats():
    """
    Get knowledge base statistics for the dashboard.

    Returns total counts of IOCs, techniques, CVEs, and uploaded reports.
    """
    stats = get_dashboard_stats()
    return StatsResponse(
        total_iocs=stats["total_iocs"],
        total_techniques=stats["total_techniques"],
        total_cves=stats["total_cves"],
        total_uploads=stats["total_uploads"],
        feed_last_updated=stats.get("feed_last_updated", {}),
    )


@app.get("/feed-summary")
def feed_summary(days: int = 7):
    """
    Get a summary of what threat intelligence was added
    over the last N days.

    Example:
        GET /feed-summary?days=7
    """
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not loaded.")

    summary_text = engine.ioc_summary(days=days)
    feed_log     = get_feed_summary(days=days)

    return {
        "days":    days,
        "summary": summary_text,
        "feeds":   feed_log,
    }


@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    """
    Upload a threat intelligence report (PDF, DOCX, TXT, CSV).
    The file will be processed, IOCs extracted, and stored
    in the knowledge base.

    After uploading run:
        py -3.11 scripts/run_pipeline.py --embed-only
    to add the file to the chatbot.
    """
    allowed = {".pdf", ".docx", ".txt", ".csv", ".ioc"}
    ext     = Path(file.filename).suffix.lower()

    if ext not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"File type {ext} not supported. Use: {', '.join(allowed)}"
        )

    try:
        file_bytes = await file.read()
        record     = process_file(file_bytes, file.filename)

        # Save full text for embedding
        text_dir = Path("data/raw/uploads")
        text_dir.mkdir(parents=True, exist_ok=True)
        (text_dir / f"{record['id']}.txt").write_text(
            record["text"], encoding="utf-8"
        )

        save_upload_record(record)
        insert_uploaded_file(record)

        return {
            "status":     "success",
            "filename":   record["filename"],
            "file_id":    record["id"],
            "char_count": record["char_count"],
            "ioc_count":  record["ioc_count"],
            "iocs":       record["iocs"],
            "message":    "File processed. Run --embed-only to add to chatbot.",
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/mitre/{technique_id}")
def get_technique(technique_id: str):
    """
    Get details about a specific MITRE ATT&CK technique by ID.

    Example:
        GET /mitre/T1059
    """
    if not engine:
        raise HTTPException(status_code=503, detail="Engine not loaded.")

    answer, chunks = engine.mitre_mapping(technique_id)
    return {
        "technique_id": technique_id,
        "answer":       answer,
        "sources":      [{"name": c.name, "relevance": round(1-c.distance,2)}
                         for c in chunks],
    }
