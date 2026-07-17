# Cyberthreat Intelligence Knowledge Base

An AI-powered threat intelligence platform that lets security analysts ask plain English questions about threats, vulnerabilities, and attack techniques, instead of manually searching through dozens of feeds.

Built for SPR888 Capstone, Group 1 · Seneca Polytechnic.

---

## What it does

- **Aggregates** threat intelligence from 6 public sources
- **Embeds** everything into a searchable vector database
- **Answers** natural language questions with cited sources using RAG
- **Visualizes** IOCs, CVEs, and MITRE ATT&CK techniques in a SOC-style portal
- **Extracts** IOCs automatically from uploaded PDF/DOCX/CSV threat reports

---

## Evaluation Results

Measured against 30 ground-truth test queries:

| Metric | Result | Target | Status |
|---|---|---|---|
| Retrieval Accuracy | **96.7%** | ≥ 75% | ✅ Pass |
| Hallucination Rate | **6.7%** | ≤ 20% | ✅ Pass |
| Keyword Match Rate | **93.3%** | — | — |

Full results in `evaluation/results.csv` and `evaluation/summary.json`.

---

## Tech Stack

| Layer | Technology |
|---|---|
| LLM | OpenAI GPT-4o-mini |
| Embeddings | OpenAI text-embedding-3-small |
| Vector DB | ChromaDB 0.4.24 (local, persistent) |
| Structured DB | SQLite with STIX 2.x normalization |
| Backend API | FastAPI + Uvicorn |
| Frontend | Streamlit (dark SOC theme) |
| Language | Python 3.11 |

---

## Data Sources

## Data Sources

| Source | Type | Status |
|---|---|---|
| MITRE ATT&CK | Tactics & techniques | ✅ Live |
| NVD / CVE | Vulnerabilities | ✅ Live |
| AlienVault OTX | Threat pulses | ✅ Live |
| URLhaus | Malware URLs | ✅ Live |
| Blocklist.de | Attack IPs | ✅ Live |
| CrowdSec | Enriched IPs | ✅ Live |



---

## Setup

### Requirements
- Python **3.11** (not 3.12 or 3.14 - ChromaDB compatibility)
- Git
- OpenAI API key

### Install

```bash
git clone https://github.com/Amaalim1/cyber-Threat-Intelligence-kb.git
cd cyber-Threat-Intelligence-kb

py -3.11 -m pip install -r requirements.txt
py -3.11 -m pip install "numpy<2.0"
py -3.11 -m pip install chromadb==0.4.24
py -3.11 -m pip install onnxruntime==1.16.3
py -3.11 -m pip install openai==0.28
```

### Configure

```bash
copy .env.example .env
```

Open `.env` and fill in:
