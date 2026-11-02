# CTI-RAG Project Overview

**Project name:** CTI-RAG System Integration & Deployment  
**Document status:** Working overview of the current prototype and target system  
**Last updated:** 31 October 2026

## 1. Project idea

This project aims to build a Cyber Threat Intelligence (CTI) assistant that answers questions using trusted threat-intelligence material. It will retrieve relevant evidence from a local knowledge base and use a language model to produce grounded responses with traceable sources. The intended system will expose this capability through a secured API and will later be evaluated for answer quality, latency, and reliability.

The current work is focused on the data and retrieval foundation. The complete API, generation, security, and deployment goals are future work unless explicitly marked as implemented below.

## 2. Target architecture

```text
CTI sources
    -> collection and normalization
    -> source records (JSONL)
    -> semantic/structured units
    -> bounded chunks
    -> embedding model
    -> FAISS vector index + aligned metadata
    -> retrieve relevant evidence for a user query
    -> LLM response grounded in retrieved evidence
    -> secured FastAPI endpoints
```

The planned API may later integrate with MISP. Authentication, authorization, deployment, and operational monitoring are part of the target project, not claims about the current prototype.

## 3. Sources in the current corpus

The active source families are:

- **MITRE ATT&CK:** adversary tactics, techniques, groups, and software.
- **OWASP:** application-security and attack guidance.
- **CISA KEV:** vulnerabilities known to be exploited in the wild.
- **NVD/CVE:** vulnerability descriptions and associated CVE information.
- **CISA advisories:** advisory and vulnerability information, including structured CSAF data where available.

NIST PDF material was deferred from the active CTI corpus because its PDF/table extraction required extra handling and it was not the immediate priority. It can be reconsidered later with a suitable extraction pipeline.

## 4. Work completed so far

### Collection and corpus construction

Collection scripts create local source records and `scripts/build_sources.py` assembles them into `data/knowledge_base/sources.jsonl`. CISA advisory extraction was adjusted to use structured CSAF data when available, including CVE-specific records, rather than relying only on page text or RSS summaries.

The latest corpus validation reported by the project owner contained **4,066 records**: 502 CISA advisory records, 1,764 CISA KEV records, 1,764 NVD/CVE records, 15 MITRE ATT&CK records, and 21 OWASP records. That validation reported zero errors and 19 warnings. The warnings included duplicate/repeated text and a few replacement characters; they should remain visible as data-quality follow-up items.

### Text preparation, units, and chunks

The preprocessing pipeline includes cleaning and sentence segmentation. `scripts/build_units.py` creates semantically or structurally meaningful units; structured vulnerability records are kept as records rather than treated as ordinary prose. `scripts/build_chunks.py` groups units into chunks while respecting structural boundaries, with a target limit of 350 tokens and 40 tokens of overlap. CISA CVE chunks carry CVE context and preserve product/version and remediation associations.

The latest reported unit build produced **4,196 units**. The latest reported chunk build produced **7,224 chunks**. Chunk validation reported zero errors, a maximum of 350 tokens, and nine duplicate-text warnings covering 13 chunks in eight groups. These warnings were based on text alone, so repeated text can belong to different records and does not automatically mean the records are interchangeable.

### Embedding and vector index

`scripts/build_faiss_index.py` embeds chunk text with Sentence Transformers, normalizes vectors, and stores them in a FAISS `IndexFlatIP` index for cosine-similarity search. Metadata is written in the same order as the vectors, with `vector_id` linking each record to its vector. The manifest records model name, dimensions, vector count, and batch size.

The existing on-disk manifest currently identifies an older successful index made with **`BAAI/bge-small-en-v1.5`**, containing 7,224 vectors of dimension 384. The configured target model is **`BAAI/bge-m3`**. The project owner reported starting a BGE-M3 rebuild; the last progress output available while this document was prepared was 13 of 452 batches. Therefore, BGE-M3 completion has not yet been confirmed, and the current manifest still describes the older BGE-small index.

The embedding batch size is currently fixed at 16 in the index-building script. This is a provisional configuration, not a benchmarked optimum. It should be justified with measured runtime and peak memory on the target machine.

## 5. Repository map

- `scripts/collect_*.py` — source-specific collection.
- `scripts/build_sources.py` — assembles collected inputs into source records.
- `scripts/validate_corpus.py` — checks source-record integrity and reports quality warnings.
- `scripts/segment_sentences.py` — sentence segmentation stage.
- `scripts/build_units.py` — creates semantic or structured units.
- `scripts/build_chunks.py` — creates bounded, overlapping chunks.
- `scripts/validate_chunks.py` — checks chunk integrity and token limits.
- `scripts/build_faiss_index.py` — generates embeddings and writes FAISS index artifacts.
- `src/config.py` — reads local configuration, including `EMBEDDING_MODEL` from `.env`.
- `src/text_processing.py`, `src/document_loader.py` — text processing and document loading helpers.
- `data/knowledge_base/` — local generated JSONL stages (`sources`, `sentences`, `units`, `chunks`).
- `artifacts/cti_faiss/` — local FAISS index, aligned metadata, and manifest.

Corpus data and generated index artifacts are local project outputs and are ignored by Git according to the project’s data-handling setup. Do not commit secrets from `.env`.

## 6. What remains for the final project

1. Confirm the BGE-M3 indexing run completes; check the resulting manifest, FAISS vector count, dimensions, and metadata alignment.
2. Benchmark batch sizes on the target hardware and document the selected value.
3. Implement and validate a retrieval/query layer that loads FAISS, embeds user queries with the same model, retrieves chunks, and returns their source metadata.
4. Add LLM generation grounded in retrieved evidence, with source attribution and a clear response when evidence is insufficient.
5. Build FastAPI endpoints and API documentation (OpenAPI/Swagger).
6. Add authentication and authorization (JWT or OAuth2 as appropriate) and define secure handling of CTI data.
7. Decide whether and how to integrate with MISP.
8. Add unit and integration tests, retrieval and answer-quality evaluation, latency measurements, and a performance report.
9. Document deployment, configuration, architecture, and operational limitations.

## 7. Current status at a glance

| Area | Status |
|---|---|
| CTI collection and local corpus assembly | Implemented for the listed source families; quality warnings remain |
| Cleaning, sentence segmentation, units, and chunks | Implemented; latest reported chunk validation had zero errors and duplicate-text warnings |
| BGE-small embeddings and FAISS index | Previously completed and verified: 7,224 vectors, 384 dimensions |
| BGE-M3 embeddings and FAISS index | Rebuild started; completion not yet confirmed in the available output |
| Retrieval API and grounded LLM responses | Planned / not yet evidenced in the current repository files |
| Authentication, MISP integration, deployment, and performance report | Planned |

## 8. Reproducibility notes

The configured model is read through `src/config.py`; a process-level `EMBEDDING_MODEL` environment variable takes precedence over `.env`. Use the project virtual environment when running scripts. Before treating a new index as complete, confirm that the build output names the intended model and that the manifest, FAISS index, and metadata file agree on model, vector count, and dimensions.
