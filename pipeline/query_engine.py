"""
pipeline/query_engine.py
Core RAG logic: semantic search over ChromaDB + GPT-4o-mini answer generation.
Compatible with openai==0.28 and chromadb==0.4.24
"""

import os
import sys
from dataclasses import dataclass
from pathlib import Path

import chromadb
import openai
from chromadb.utils import embedding_functions
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent.parent))
from storage.structured_store import (
    get_iocs,
    get_mitre_techniques,
    get_cves,
    get_uploaded_files,
    get_dashboard_stats,
    get_feed_summary,
)

load_dotenv()

OPENAI_API_KEY  = os.getenv("OPENAI_API_KEY")
CHROMA_PATH     = os.getenv("CHROMA_PATH", "./data/chroma_db")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small")
CHAT_MODEL      = os.getenv("CHAT_MODEL", "gpt-4o-mini")
TOP_K           = int(os.getenv("TOP_K_RESULTS", "5"))

openai.api_key = OPENAI_API_KEY

SYSTEM_PROMPT = """You are a cybersecurity threat intelligence analyst assistant.
Answer questions using ONLY the provided context chunks from the knowledge base.
Always cite your sources clearly, for example:
  [MITRE T1059], [CVE-2024-1234], [OTX Pulse], [URLhaus],
  [Blocklist.de], [CrowdSec], or [Uploaded Report: filename].
If the context does not contain enough information to answer, say so clearly.
Do not make up facts. Be concise and use cybersecurity terminology correctly."""


@dataclass
class SearchResult:
    chunk_id:  str
    text:      str
    source:    str
    item_type: str
    name:      str
    severity:  str
    ioc_type:  str
    distance:  float


class QueryEngine:
    def __init__(self):
        client   = chromadb.PersistentClient(path=CHROMA_PATH)
        embed_fn = embedding_functions.OpenAIEmbeddingFunction(
            api_key=OPENAI_API_KEY,
            model_name=EMBEDDING_MODEL,
        )
        self.collection = client.get_or_create_collection(
            name="cti_knowledge_base",
            embedding_function=embed_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def search(
        self,
        query: str,
        top_k: int = TOP_K,
        source_filter: str = None,
        severity_filter: str = None,
        ioc_type_filter: str = None,
    ) -> list:
        where = {}
        filters = []

        if source_filter and source_filter != "all":
            filters.append({"source": {"$eq": source_filter}})
        if severity_filter and severity_filter != "all":
            filters.append({"severity": {"$eq": severity_filter.upper()}})
        if ioc_type_filter and ioc_type_filter != "all":
            filters.append({"ioc_type": {"$eq": ioc_type_filter}})

        if len(filters) == 1:
            where = filters[0]
        elif len(filters) > 1:
            where = {"$and": filters}

        kwargs = dict(query_texts=[query], n_results=top_k)
        if where:
            kwargs["where"] = where

        try:
            results = self.collection.query(**kwargs)
        except Exception as e:
            print(f"  Search error: {e}")
            return []

        output = []
        for i, doc in enumerate(results["documents"][0]):
            meta = results["metadatas"][0][i]
            dist = results["distances"][0][i]
            output.append(SearchResult(
                chunk_id  = results["ids"][0][i],
                text      = doc,
                source    = meta.get("source", ""),
                item_type = meta.get("type", ""),
                name      = meta.get("name", ""),
                severity  = meta.get("severity", ""),
                ioc_type  = meta.get("ioc_type", ""),
                distance  = round(dist, 4),
            ))
        return output

    def answer(
        self,
        query: str,
        source_filter: str = None,
        severity_filter: str = None,
        ioc_type_filter: str = None,
    ) -> tuple:
        chunks = self.search(
            query,
            source_filter=source_filter,
            severity_filter=severity_filter,
            ioc_type_filter=ioc_type_filter,
        )

        if not chunks:
            return (
                "No relevant information found in the knowledge base "
                "for that query. Try adjusting your filters or rephrasing.",
                []
            )

        context = "\n\n---\n\n".join(
            f"[Source: {c.source.upper()} | {c.name}]\n{c.text}"
            for c in chunks
        )

        response = openai.ChatCompletion.create(
            model=CHAT_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": (
                    f"Context:\n{context}\n\n"
                    f"Question: {query}"
                )},
            ],
            temperature=0.2,
        )
        return response.choices[0].message["content"], chunks

    def mitre_mapping(self, description: str) -> tuple:
        query  = f"MITRE ATT&CK techniques tactics for: {description}"
        chunks = self.search(query, source_filter="mitre", top_k=8)

        if not chunks:
            return "No matching MITRE ATT&CK techniques found.", []

        context = "\n\n---\n\n".join(
            f"[{c.name}]\n{c.text}" for c in chunks
        )

        prompt = f"""You are a cybersecurity analyst.
Given the following attack description and MITRE ATT&CK context,
identify the most relevant tactics and techniques.
For each technique list: Technique ID, Name, Tactic, and why it applies.

Attack description: {description}

MITRE Context:
{context}"""

        response = openai.ChatCompletion.create(
            model=CHAT_MODEL,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
        )
        return response.choices[0].message["content"], chunks

    def ioc_summary(self, days: int = 7) -> str:
        feed_data  = get_feed_summary(days)
        ioc_counts = {
            "ip":     len(get_iocs(ioc_type="ip",  limit=1000)),
            "url":    len(get_iocs(ioc_type="url", limit=1000)),
            "domain": len(get_iocs(ioc_type="domain", limit=1000)),
            "hash":   len(get_iocs(ioc_type="md5", limit=1000)),
        }

        feed_lines = "\n".join(
            f"- {f['source']}: {f['total_added']} records "
            f"(last updated: {f['last_updated'][:10] if f['last_updated'] else 'unknown'})"
            for f in feed_data
        ) or "No feed updates found for this period."

        prompt = f"""You are a cybersecurity analyst writing a brief IOC summary.
Based on the data below, write a short plain English summary of what new
threat intelligence was added in the last {days} days.
Be specific with numbers. Keep it under 150 words.

Feed updates:
{feed_lines}

IOC type totals in database:
- IP addresses: {ioc_counts['ip']}
- Malware URLs: {ioc_counts['url']}
- Domains:      {ioc_counts['domain']}
- File hashes:  {ioc_counts['hash']}"""

        response = openai.ChatCompletion.create(
            model=CHAT_MODEL,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
        )
        return response.choices[0].message["content"]

    def summarize_report(self, filename: str) -> tuple:
        query  = f"summary key findings IOCs threats from {filename}"
        chunks = self.search(query, source_filter="uploaded_file", top_k=8)

        if not chunks:
            return (
                f"Could not find content from {filename} in the knowledge base. "
                "Make sure the file was uploaded and the pipeline was run.",
                []
            )

        context = "\n\n---\n\n".join(c.text for c in chunks)

        prompt = f"""You are a cybersecurity analyst.
Summarize the following threat report and tell the analyst
what to investigate first. Include:
1. A 3-5 sentence summary of the main threat
2. Key IOCs found (IPs, domains, hashes, CVEs)
3. MITRE ATT&CK techniques if mentioned
4. Top 3 recommended investigation steps

Report content:
{context}"""

        response = openai.ChatCompletion.create(
            model=CHAT_MODEL,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
        )
        return response.choices[0].message["content"], chunks

    def get_stats(self) -> dict:
        return get_dashboard_stats()
