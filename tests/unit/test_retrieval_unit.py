
from __future__ import annotations

from unittest.mock import Mock

import pytest
from langchain_core.documents import Document

from src.rag.bm25_store import tokenize_text
from src.rag.hybrid_retriever import (
    BM25CTIRetriever,
    HybridCTIRetriever,
)


# ============================================================
# BM25 — Tokenisation
# ============================================================

def test_tokenize_preserves_cve_and_attack_ids():
    text = "CVE-2024-12345 and T1110.003"

    tokens = tokenize_text(text)

    assert "cve-2024-12345" in tokens
    assert "t1110.003" in tokens


def test_tokenize_is_case_insensitive():
    text = "CVE-2024-12345 T1110.003"

    tokens_upper = tokenize_text(text)
    tokens_lower = tokenize_text(text.lower())

    assert tokens_upper == tokens_lower


def test_tokenize_empty_text():
    assert tokenize_text("") == []


# ============================================================
# BM25 — Recherche lexicale
# ============================================================

class FakeBM25Index:
    def __init__(self):
        self.received_query = None
        self.received_k = None

    def retrieve(self, query_tokens, *, k, show_progress):
        self.received_query = query_tokens
        self.received_k = k

        return (
            [[1, -1, 0]],
            [[0.85, 0.0, 0.0]],
        )


def test_bm25_search_maps_valid_results():
    index = FakeBM25Index()

    rows = [
        {
            "chunk_id": "chunk-0",
            "text": "Phishing detection",
            "source": "OWASP",
        },
        {
            "chunk_id": "chunk-1",
            "text": "Brute-force detection",
            "source": "MITRE",
        },
    ]

    retriever = BM25CTIRetriever(
        bm25_index=index,
        documents=rows,
        top_k=5,
    )

    documents, timings = retriever.search_with_timings(
        "brute-force detection"
    )

    assert len(documents) == 1
    assert documents[0].id == "chunk-1"
    assert documents[0].page_content == "Brute-force detection"
    assert documents[0].metadata["source"] == "MITRE"
    assert documents[0].metadata["bm25_rank"] == 1
    assert documents[0].metadata["bm25_score"] == pytest.approx(0.85)

    assert index.received_k == 2
    assert "bm25_query_tokenization_ms" in timings


def test_bm25_empty_query_returns_no_documents():
    index = Mock()

    retriever = BM25CTIRetriever(
        bm25_index=index,
        documents=[
            {
                "chunk_id": "chunk-0",
                "text": "Some CTI text",
            }
        ],
        top_k=5,
    )

    documents, timings = retriever.search_with_timings("   ")

    assert documents == []
    assert timings["bm25_search_and_mapping_ms"] == 0.0
    index.retrieve.assert_not_called()


# ============================================================
# Hybrid retrieval — Fusion et métadonnées
# ============================================================

def make_document(
    chunk_id: str,
    text: str,
    **metadata,
) -> Document:
    return Document(
        id=chunk_id,
        page_content=text,
        metadata={
            "chunk_id": chunk_id,
            **metadata,
        },
    )


def test_hybrid_retriever_maps_fusion_metadata():
    dense_doc = make_document(
        "chunk-A",
        "Dense result",
        similarity_score=0.91,
    )

    bm25_doc = make_document(
        "chunk-A",
        "BM25 result",
        bm25_score=12.5,
    )

    fused_doc = make_document(
        "chunk-A",
        "Fused result",
    )

    dense_retriever = Mock()
    dense_retriever.search_with_timings.return_value = (
        [dense_doc],
        {"dense_search_ms": 10.0},
    )

    bm25_retriever = Mock()
    bm25_retriever.search_with_timings.return_value = (
        [bm25_doc],
        {"bm25_search_ms": 5.0},
    )

    ensemble = Mock()
    ensemble.weighted_reciprocal_rank.return_value = [fused_doc]

    retriever = HybridCTIRetriever(
        dense_retriever=dense_retriever,
        bm25_retriever=bm25_retriever,
        ensemble_retriever=ensemble,
        top_k=5,
        candidate_k=10,
        return_candidates=False,
    )

    documents, timings = retriever.retrieve_with_timings(
        "brute-force detection"
    )

    assert len(documents) == 1

    result = documents[0]

    assert result.metadata["fusion_rank"] == 1
    assert result.metadata["dense_rank"] == 1
    assert result.metadata["bm25_rank"] == 1
    assert result.metadata["dense_score"] == pytest.approx(0.91)
    assert result.metadata["bm25_score"] == pytest.approx(12.5)

    assert "rrf_fusion_and_metadata_mapping_ms" in timings

    # Le document original ne doit pas être modifié.
    assert "fusion_rank" not in fused_doc.metadata


def test_hybrid_empty_query_skips_search():
    dense_retriever = Mock()
    bm25_retriever = Mock()
    ensemble = Mock()

    retriever = HybridCTIRetriever(
        dense_retriever=dense_retriever,
        bm25_retriever=bm25_retriever,
        ensemble_retriever=ensemble,
        top_k=5,
        candidate_k=10,
    )

    documents, timings = retriever.retrieve_with_timings("   ")

    assert documents == []
    assert timings == {}

    dense_retriever.search_with_timings.assert_not_called()
    bm25_retriever.search_with_timings.assert_not_called()
    ensemble.weighted_reciprocal_rank.assert_not_called()
