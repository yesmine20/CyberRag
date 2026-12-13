"""Hybrid dense + BM25 retrieval with Reciprocal Rank Fusion."""

from __future__ import annotations

import re
import time
from typing import Any

from langchain_classic.retrievers.ensemble import EnsembleRetriever
from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from pydantic import ConfigDict, Field

from src.config import settings
from src.rag.bm25_store import load_bm25_index, tokenize_text
from src.rag.langsmith_tracing import trace_stage
from src.rag.retriever import create_retriever


class HybridCTIRetriever(BaseRetriever):
    """Fuse dense BGE/FAISS and lexical BM25 rankings with LangChain RRF.

    By default, return only ``top_k`` results. Set ``return_candidates`` when
    this retriever feeds a downstream reranker; it will then return up to
    ``candidate_k`` fused documents instead of truncating the pool early.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    dense_retriever: Any = Field(exclude=True)
    bm25_retriever: Any = Field(exclude=True)
    ensemble_retriever: Any = Field(exclude=True)
    top_k: int = 5
    candidate_k: int = settings.candidate_k
    return_candidates: bool = False
    rrf_constant: int = 60
    initialization_timings_ms: dict[str, float] = Field(default_factory=dict)

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Document]:
        del run_manager
        documents, _ = self.retrieve_with_timings(query)
        return documents

    def retrieve_with_timings(
        self, query: str
    ) -> tuple[list[Document], dict[str, float]]:
        timings: dict[str, float] = {}
        if not query.strip():
            return [], timings

        dense_docs, dense_timings = trace_stage(
            "Recherche dense / FAISS",
            lambda: self.dense_retriever.search_with_timings(query),
            run_type="retriever",
        )
        timings.update(dense_timings)
        bm25_docs, bm25_timings = trace_stage(
            "Recherche lexicale / BM25",
            lambda: self.bm25_retriever.search_with_timings(query),
            run_type="retriever",
        )
        timings.update(bm25_timings)

        # LangChain's EnsembleRetriever owns the RRF calculation and sorting.
        started = time.perf_counter()
        ranked = trace_stage(
            "Fusion Reciprocal Rank Fusion",
            lambda: self.ensemble_retriever.weighted_reciprocal_rank(
                [dense_docs, bm25_docs]
            ),
            run_type="retriever",
        )
        dense_by_id = {
            str(doc.metadata.get("chunk_id", doc.id or "")): (rank, doc)
            for rank, doc in enumerate(dense_docs, start=1)
        }
        bm25_by_id = {
            str(doc.metadata.get("chunk_id", doc.id or "")): (rank, doc)
            for rank, doc in enumerate(bm25_docs, start=1)
        }

        # candidate_k is the maximum size of the fused pool, not the size of
        # each input list. Dense and BM25 may contribute up to 2*candidate_k
        # unique documents before RRF; cap the sorted union here.
        result_limit = self.candidate_k if self.return_candidates else self.top_k
        results: list[Document] = []
        for fusion_rank, original in enumerate(ranked[:result_limit], start=1):
            document = original.model_copy(deep=True)
            chunk_id = str(document.metadata.get("chunk_id", document.id or ""))
            dense_match = dense_by_id.get(chunk_id)
            bm25_match = bm25_by_id.get(chunk_id)
            document.metadata.update({
                "fusion_rank": fusion_rank,
                "dense_rank": dense_match[0] if dense_match else None,
                "bm25_rank": bm25_match[0] if bm25_match else None,
                "dense_score": (
                    dense_match[1].metadata.get("similarity_score")
                    if dense_match else None
                ),
                "bm25_score": (
                    bm25_match[1].metadata.get("bm25_score")
                    if bm25_match else None
                ),
            })
            results.append(document)
        timings["rrf_fusion_and_metadata_mapping_ms"] = (
            time.perf_counter() - started
        ) * 1000
        return results, timings

    def retrieve_exact_cves_with_timings(
        self, cve_ids: tuple[str, ...]
    ) -> tuple[list[Document], dict[str, float]]:
        """Resolve explicit CVE IDs from indexed metadata without top-k truncation."""
        return self.bm25_retriever.retrieve_exact_cves_with_timings(cve_ids)


def create_hybrid_retriever(
    top_k: int = 5,
    candidate_k: int = settings.candidate_k,
    rrf_constant: int = 60,
    return_candidates: bool = False,
    bm25_retriever: Any | None = None,
) -> HybridCTIRetriever:
    if top_k < 1 or candidate_k < top_k:
        raise ValueError("top_k doit être >= 1 et candidate_k doit être >= top_k")
    if rrf_constant < 1:
        raise ValueError("rrf_constant doit être supérieur ou égal à 1")
    dense_retriever = create_retriever(top_k=candidate_k)
    if bm25_retriever is None:
        bm25_retriever = create_bm25_retriever(top_k=candidate_k)
    started = time.perf_counter()
    ensemble_retriever = EnsembleRetriever(
        retrievers=[dense_retriever, bm25_retriever],
        weights=[0.5, 0.5],
        c=rrf_constant,
        id_key="chunk_id",
    )
    initialization_timings = {
        **dense_retriever.initialization_timings_ms,
        **bm25_retriever.initialization_timings_ms,
        "rrf_ensemble_initialization_ms": (time.perf_counter() - started) * 1000,
    }
    return HybridCTIRetriever(
        dense_retriever=dense_retriever,
        bm25_retriever=bm25_retriever,
        ensemble_retriever=ensemble_retriever,
        top_k=top_k,
        candidate_k=candidate_k,
        return_candidates=return_candidates,
        rrf_constant=rrf_constant,
        initialization_timings_ms=initialization_timings,
    )


class BM25CTIRetriever(BaseRetriever):
    """Lexical-only BM25 retriever over the persisted BM25S index."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    bm25_index: Any = Field(exclude=True)
    documents: list[dict[str, Any]] = Field(exclude=True)
    documents_by_cve: dict[str, list[dict[str, Any]]] = Field(
        default_factory=dict, exclude=True
    )
    top_k: int = 5
    initialization_timings_ms: dict[str, float] = Field(default_factory=dict)

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Document]:
        del run_manager
        documents, _ = self.search_with_timings(query)
        return documents

    def search_with_timings(
        self, query: str
    ) -> tuple[list[Document], dict[str, float]]:
        timings: dict[str, float] = {}
        started = time.perf_counter()
        query_tokens = [tokenize_text(query)]
        timings["bm25_query_tokenization_ms"] = (time.perf_counter() - started) * 1000
        if not query_tokens[0]:
            timings["bm25_search_and_mapping_ms"] = 0.0
            return [], timings

        started = time.perf_counter()
        document_ids, scores = self.bm25_index.retrieve(
            query_tokens,
            k=min(self.top_k, len(self.documents)),
            show_progress=False,
        )
        results: list[Document] = []
        for rank, (document_id, score) in enumerate(
            zip(document_ids[0], scores[0]), start=1
        ):
            if int(document_id) < 0 or float(score) <= 0.0:
                continue
            row = self.documents[int(document_id)]
            chunk_id = str(row["chunk_id"])
            results.append(Document(
                id=chunk_id,
                page_content=row["text"],
                metadata={
                    **{key: value for key, value in row.items() if key != "text"},
                    "bm25_rank": rank,
                    "bm25_score": float(score),
                },
            ))
        timings["bm25_search_and_mapping_ms"] = (time.perf_counter() - started) * 1000
        return results, timings

    def retrieve_exact_cves_with_timings(
        self, cve_ids: tuple[str, ...]
    ) -> tuple[list[Document], dict[str, float]]:
        """Fetch all chunks tagged with requested CVEs using a metadata map."""
        started = time.perf_counter()
        grouped = [self.documents_by_cve.get(cve_id.upper(), []) for cve_id in cve_ids]
        results: list[Document] = []
        seen_chunk_ids: set[str] = set()

        # Interleave CVEs so a global top_n limit keeps evidence for each ID.
        for offset in range(max((len(rows) for rows in grouped), default=0)):
            for rows in grouped:
                if offset >= len(rows):
                    continue
                row = rows[offset]
                chunk_id = str(row.get("chunk_id", ""))
                if not chunk_id or chunk_id in seen_chunk_ids:
                    continue
                results.append(Document(
                    id=chunk_id,
                    page_content=str(row["text"]),
                    metadata={key: value for key, value in row.items() if key != "text"},
                ))
                seen_chunk_ids.add(chunk_id)

        return results, {
            "exact_cve_metadata_lookup_ms": (time.perf_counter() - started) * 1000
        }


def create_bm25_retriever(top_k: int = 5) -> BM25CTIRetriever:
    if top_k < 1:
        raise ValueError("top_k doit être supérieur ou égal à 1")
    started = time.perf_counter()
    bm25_index, documents = load_bm25_index()
    index_load_ms = (time.perf_counter() - started) * 1000
    documents_by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in documents:
        cve_id = row.get("cve_id")
        if isinstance(cve_id, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id.upper()):
            documents_by_cve.setdefault(cve_id.upper(), []).append(row)
    return BM25CTIRetriever(
        bm25_index=bm25_index,
        documents=documents,
        documents_by_cve=documents_by_cve,
        top_k=top_k,
        initialization_timings_ms={"bm25_index_load_and_validation_ms": index_load_ms},
    )
