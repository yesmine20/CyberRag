"""Hybrid dense + BM25 retrieval with Reciprocal Rank Fusion."""

from __future__ import annotations

from typing import Any

from langchain_classic.retrievers.ensemble import EnsembleRetriever
from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from pydantic import ConfigDict, Field

from src.rag.bm25_store import load_bm25_index, tokenize_text
from src.rag.retriever import create_retriever


class HybridCTIRetriever(BaseRetriever):
    """Fuse dense BGE/FAISS and lexical BM25 rankings with LangChain RRF."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    dense_retriever: Any = Field(exclude=True)
    bm25_retriever: Any = Field(exclude=True)
    ensemble_retriever: Any = Field(exclude=True)
    top_k: int = 5
    candidate_k: int = 50
    rrf_constant: int = 60

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Document]:
        del run_manager
        if not query.strip():
            return []

        dense_docs = self.dense_retriever.invoke(query)
        bm25_docs = self.bm25_retriever.invoke(query)

        # LangChain's EnsembleRetriever owns the RRF calculation and sorting.
        ranked = self.ensemble_retriever.weighted_reciprocal_rank(
            [dense_docs, bm25_docs]
        )
        dense_by_id = {
            str(doc.metadata.get("chunk_id", doc.id or "")): (rank, doc)
            for rank, doc in enumerate(dense_docs, start=1)
        }
        bm25_by_id = {
            str(doc.metadata.get("chunk_id", doc.id or "")): (rank, doc)
            for rank, doc in enumerate(bm25_docs, start=1)
        }

        results: list[Document] = []
        for fusion_rank, original in enumerate(ranked[: self.top_k], start=1):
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
        return results


def create_hybrid_retriever(
    top_k: int = 5, candidate_k: int = 50, rrf_constant: int = 60
) -> HybridCTIRetriever:
    if top_k < 1 or candidate_k < top_k:
        raise ValueError("top_k doit être >= 1 et candidate_k doit être >= top_k")
    if rrf_constant < 1:
        raise ValueError("rrf_constant doit être supérieur ou égal à 1")
    dense_retriever = create_retriever(top_k=candidate_k)
    bm25_retriever = create_bm25_retriever(top_k=candidate_k)
    ensemble_retriever = EnsembleRetriever(
        retrievers=[dense_retriever, bm25_retriever],
        weights=[0.5, 0.5],
        c=rrf_constant,
        id_key="chunk_id",
    )
    return HybridCTIRetriever(
        dense_retriever=dense_retriever,
        bm25_retriever=bm25_retriever,
        ensemble_retriever=ensemble_retriever,
        top_k=top_k,
        candidate_k=candidate_k,
        rrf_constant=rrf_constant,
    )


class BM25CTIRetriever(BaseRetriever):
    """Lexical-only BM25 retriever over the persisted BM25S index."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    bm25_index: Any = Field(exclude=True)
    documents: list[dict[str, Any]] = Field(exclude=True)
    top_k: int = 5

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Document]:
        del run_manager
        query_tokens = [tokenize_text(query)]
        if not query_tokens[0]:
            return []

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
        return results


def create_bm25_retriever(top_k: int = 5) -> BM25CTIRetriever:
    if top_k < 1:
        raise ValueError("top_k doit être supérieur ou égal à 1")
    bm25_index, documents = load_bm25_index()
    return BM25CTIRetriever(
        bm25_index=bm25_index,
        documents=documents,
        top_k=top_k,
    )
