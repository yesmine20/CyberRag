"""LangChain retriever backed by the existing native FAISS index."""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.retrievers import BaseRetriever
from pydantic import ConfigDict, Field

from src.config import settings
from src.rag.embeddings import create_embeddings
from src.rag.vector_store import load_faiss_index


class FaissCTIRetriever(BaseRetriever):
    """Search normalized BGE-M3 query vectors against the persisted FAISS index."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    index: Any = Field(exclude=True)
    documents_by_vector_id: dict[int, Any] = Field(exclude=True)
    embeddings: Any = Field(exclude=True)
    top_k: int = 3
    initialization_timings_ms: dict[str, float] = Field(default_factory=dict)

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Any]:
        del run_manager  # Required LangChain hook; no callback-specific logic here.
        documents, _ = self.search_with_timings(query)
        return documents

    def search_with_timings(
        self, query: str
    ) -> tuple[list[Any], dict[str, float]]:
        timings: dict[str, float] = {}
        if not query.strip():
            return [], timings

        started = time.perf_counter()
        vector = np.asarray(self.embeddings.embed_query(query), dtype=np.float32)
        timings["query_embedding_ms"] = (time.perf_counter() - started) * 1000
        if vector.ndim != 1:
            raise ValueError(f"Embedding de requête invalide : shape={vector.shape}")
        if vector.shape[0] != self.index.d:
            raise ValueError(
                f"Dimension de requête ({vector.shape[0]}) différente de l'index "
                f"({self.index.d})"
            )
        if not np.isfinite(vector).all():
            raise ValueError("L'embedding de la requête contient des valeurs non finies")
        norm = float(np.linalg.norm(vector))
        if not np.isclose(norm, 1.0, atol=1e-3):
            raise ValueError(f"L'embedding de la requête n'est pas normalisé (norme={norm})")

        started = time.perf_counter()
        scores, vector_ids = self.index.search(vector.reshape(1, -1), self.top_k)
        results = []
        for score, vector_id in zip(scores[0], vector_ids[0]):
            if vector_id < 0:
                continue
            document = self.documents_by_vector_id.get(int(vector_id))
            if document is None:
                raise ValueError(f"Aucune métadonnée pour le vector_id {vector_id}")
            result = document.model_copy(deep=True)
            result.metadata["similarity_score"] = float(score)
            results.append(result)
        timings["faiss_search_and_mapping_ms"] = (time.perf_counter() - started) * 1000
        return results, timings


def create_retriever(top_k: int | None = None) -> FaissCTIRetriever:
    """Create a validated retriever; no document embeddings are recalculated."""
    selected_top_k = settings.top_k if top_k is None else top_k
    if selected_top_k < 1:
        raise ValueError("top_k doit être supérieur ou égal à 1")

    started = time.perf_counter()
    loaded = load_faiss_index()
    index_load_ms = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    embeddings = create_embeddings()
    embedding_init_ms = (time.perf_counter() - started) * 1000

    return FaissCTIRetriever.model_validate(
    {
        "index": loaded.index,
        "documents_by_vector_id": loaded.documents_by_vector_id,
        "embeddings": embeddings,
        "top_k": selected_top_k,
        "initialization_timings_ms": {
            "faiss_index_and_metadata_load_ms": index_load_ms,
            "embedding_model_initialization_ms": embedding_init_ms,
        },
    }
)
