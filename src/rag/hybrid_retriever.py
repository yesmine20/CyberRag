"""Hybrid dense + BM25 retrieval with Reciprocal Rank Fusion."""

from __future__ import annotations

from typing import Any

from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from pydantic import ConfigDict, Field

from src.rag.bm25_store import load_bm25_index
from src.rag.retriever import create_retriever


class HybridCTIRetriever(BaseRetriever):
    """Fuse dense BGE/FAISS and lexical BM25 rankings using RRF."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    dense_retriever: Any = Field(exclude=True)
    bm25_index: Any = Field(exclude=True)
    tokenizer: Any = Field(exclude=True)
    documents: list[dict[str, Any]] = Field(exclude=True)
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
        query_tokens = self.tokenizer.tokenize([query])
        if not query_tokens or not query_tokens[0]:
            return dense_docs[: self.top_k]
        bm25_ids, bm25_scores = self.bm25_index.retrieve(query_tokens, k=self.candidate_k)

        fused: dict[str, dict[str, Any]] = {}

        def add(chunk_id: str, rank: int, channel: str, score: float, document: Document) -> None:
            state = fused.setdefault(
                chunk_id,
                {"document": document, "rrf_score": 0.0, "dense_rank": None,
                 "bm25_rank": None, "dense_score": None, "bm25_score": None},
            )
            state["rrf_score"] += 1.0 / (self.rrf_constant + rank)
            state[f"{channel}_rank"] = rank
            state[f"{channel}_score"] = score

        for rank, document in enumerate(dense_docs, start=1):
            chunk_id = str(document.metadata.get("chunk_id", document.id or ""))
            add(chunk_id, rank, "dense", float(document.metadata["similarity_score"]), document)

        for rank, (doc_index, score) in enumerate(zip(bm25_ids[0], bm25_scores[0]), start=1):
            if int(doc_index) < 0 or float(score) <= 0.0:
                continue
            row = self.documents[int(doc_index)]
            chunk_id = str(row["chunk_id"])
            if chunk_id in fused:
                document = fused[chunk_id]["document"]
            else:
                document = Document(
                    id=chunk_id,
                    page_content=row["text"],
                    metadata={key: value for key, value in row.items() if key != "text"},
                )
            add(chunk_id, rank, "bm25", float(score), document)

        ranked = sorted(fused.values(), key=lambda item: item["rrf_score"], reverse=True)
        results: list[Document] = []
        for item in ranked[: self.top_k]:
            document = item["document"].model_copy(deep=True)
            document.metadata.update({
                "rrf_score": item["rrf_score"],
                "dense_rank": item["dense_rank"],
                "bm25_rank": item["bm25_rank"],
                "dense_score": item["dense_score"],
                "bm25_score": item["bm25_score"],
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
    bm25_index, tokenizer, documents = load_bm25_index()
    return HybridCTIRetriever(
        dense_retriever=create_retriever(top_k=candidate_k),
        bm25_index=bm25_index,
        tokenizer=tokenizer,
        documents=documents,
        top_k=top_k,
        candidate_k=candidate_k,
        rrf_constant=rrf_constant,
    )
