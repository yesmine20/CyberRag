"""LangChain reranking components for the hybrid CTI retriever."""

from __future__ import annotations

import time
from threading import Lock
from typing import Any

from langchain_classic.retrievers.document_compressors import CrossEncoderReranker
from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.cross_encoders import BaseCrossEncoder
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from pydantic import ConfigDict, Field

from src.config import settings
from src.rag.hybrid_retriever import create_hybrid_retriever
from src.rag.langsmith_tracing import trace_stage
from src.rag.runtime import initialize_torch_runtime


class _BatchConfiguredCrossEncoder(BaseCrossEncoder):
    """Pass the configured batch size through LangChain's score interface."""

    def __init__(self, model: Any, batch_size: int) -> None:
        self.model = model
        self.batch_size = batch_size

    def score(self, text_pairs: list[tuple[str, str]]) -> Any:
        client = getattr(self.model, "client", None)
        predict = getattr(client, "predict", None)
        if not callable(predict):
            # Preserve compatibility with other CrossEncoder implementations
            # that provide only the LangChain score(text_pairs) interface.
            return self.model.score(text_pairs)

        scores = predict(text_pairs, batch_size=self.batch_size)
        # Match HuggingFaceCrossEncoder.score for two-class cross-encoders.
        if len(scores.shape) > 1:
            scores = map(lambda row: row[1], scores)
        return scores


class HybridCrossEncoderReranker(BaseRetriever):
    """Keep the hybrid retriever and cross-encoder alive for one app session.

    A lightweight LangChain compressor is created for each call so ``top_n``
    can vary, while the expensive cross-encoder model remains the same object.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    candidate_retriever: Any = Field(exclude=True)
    cross_encoder: Any = Field(exclude=True)
    candidate_k: int = settings.candidate_k
    top_n: int = settings.top_n
    reranker_batch_size: int = Field(default=settings.reranker_batch_size, ge=1)
    initialization_timings_ms: dict[str, float] = Field(default_factory=dict)

    def _get_relevant_documents(
        self,
        query: str,
        *,
        run_manager: CallbackManagerForRetrieverRun,
    ) -> list[Document]:
        del run_manager
        return self.rerank(query, top_n=self.top_n)

    def rerank(self, query: str, *, top_n: int) -> list[Document]:
        """Search once, then apply the requested cutoff using the shared model."""
        documents, _ = self.rerank_with_timings(query, top_n=top_n)
        return documents

    def rerank_with_timings(
        self, query: str, *, top_n: int
    ) -> tuple[list[Document], dict[str, float]]:
        """Return ranked chunks and wall-clock durations for each retrieval stage."""
        timings: dict[str, float] = {}
        if self.cross_encoder is None or self.candidate_retriever is None:
            raise RuntimeError("Le reranker CyberRAG est fermé.")
        if top_n < 1 or top_n > self.candidate_k:
            raise ValueError("top_n doit être compris entre 1 et candidate_k")
        if not query.strip():
            return [], timings

        candidates, retrieval_timings = self.candidate_retriever.retrieve_with_timings(
            query.strip()
        )
        timings.update(retrieval_timings)
        if not candidates:
            timings["cross_encoder_reranking_ms"] = 0.0
            return [], timings

        # CrossEncoderReranker is a lightweight LangChain configuration object;
        # it shares cross_encoder and does not instantiate or reload the model.
        compressor = CrossEncoderReranker(
            model=_BatchConfiguredCrossEncoder(
                self.cross_encoder,
                self.reranker_batch_size,
            ),
            top_n=min(top_n, len(candidates)),
        )
        started = time.perf_counter()
        # documents = trace_stage(
        #     "Reranking Cross-Encoder",
        #     lambda: compressor.compress_documents(candidates, query.strip()),
        #     run_type="retriever",
        # )
        # timings["cross_encoder_reranking_ms"] = (time.perf_counter() - started) * 1000
        # return documents, timings
        ranked_documents = trace_stage(
            "Reranking Cross-Encoder",
            lambda: compressor.compress_documents(candidates, query.strip()),
            run_type="retriever",
        )

        timings["cross_encoder_reranking_ms"] = (time.perf_counter() - started) * 1000

        return list(ranked_documents), timings

    def retrieve_exact_cves_with_timings(
        self, cve_ids: tuple[str, ...]
    ) -> tuple[list[Document], dict[str, float]]:
        """Resolve CVE identifiers through the hybrid retriever's metadata map."""
        if self.candidate_retriever is None:
            raise RuntimeError("Le reranker CyberRAG est fermé.")
        return self.candidate_retriever.retrieve_exact_cves_with_timings(cve_ids)

    def close(self) -> None:
        """Release owned model and index references when the app session ends."""
        self.cross_encoder = None
        self.candidate_retriever = None


class LazyHybridCrossEncoderReranker:
    """Load BM25 metadata immediately and heavy retrieval models on first use.

    Exact CVE questions can be served from indexed metadata without loading
    BGE-M3 or the cross-encoder. General questions create the full hybrid
    retriever and reranker on first use, then reuse them for the session.
    """

    def __init__(
        self,
        *,
        candidate_k: int = settings.candidate_k,
        top_n: int = settings.top_n,
    ) -> None:
        if candidate_k < 1:
            raise ValueError("candidate_k doit être supérieur ou égal à 1")
        if top_n < 1 or top_n > candidate_k:
            raise ValueError("top_n doit être compris entre 1 et candidate_k")
        from src.rag.hybrid_retriever import create_bm25_retriever

        started = time.perf_counter()
        self._exact_retriever = create_bm25_retriever(top_k=candidate_k)
        self.initialization_timings_ms = {
            **self._exact_retriever.initialization_timings_ms,
            "lazy_exact_lookup_initialization_ms": (time.perf_counter() - started) * 1000,
        }
        self._delegate: HybridCrossEncoderReranker | None = None
        self._delegate_lock = Lock()
        self.candidate_k = candidate_k
        self.top_n = top_n
        self._closed = False

    def _load_delegate(self) -> tuple[HybridCrossEncoderReranker, float]:
        if self._closed:
            raise RuntimeError("Le reranker CyberRAG est fermé.")
        if self._delegate is not None:
            return self._delegate, 0.0

        with self._delegate_lock:
            if self._closed:
                raise RuntimeError("Le reranker CyberRAG est fermé.")
            if self._delegate is not None:
                return self._delegate, 0.0

            started = time.perf_counter()
            delegate = create_hybrid_reranker(
                candidate_k=self.candidate_k,
                top_n=self.top_n,
                bm25_retriever=self._exact_retriever,
            )
            elapsed_ms = (time.perf_counter() - started) * 1000

            # Publish only a fully constructed delegate. If construction raises,
            # the exact retriever remains available for a later retry.
            self._delegate = delegate
            self._exact_retriever = None
            self.initialization_timings_ms.update(delegate.initialization_timings_ms)
            self.initialization_timings_ms[
                "lazy_full_retriever_initialization_ms"
            ] = elapsed_ms
            return delegate, elapsed_ms

    def retrieve_exact_cves_with_timings(
        self, cve_ids: tuple[str, ...]
    ) -> tuple[list[Document], dict[str, float]]:
        if self._closed:
            raise RuntimeError("Le reranker CyberRAG est fermé.")
        retriever = (
            self._delegate.candidate_retriever.bm25_retriever
            if self._delegate is not None
            else self._exact_retriever
        )
        return retriever.retrieve_exact_cves_with_timings(cve_ids)

    def rerank_with_timings(
        self, query: str, *, top_n: int
    ) -> tuple[list[Document], dict[str, float]]:
        if top_n < 1 or top_n > self.candidate_k:
            raise ValueError("top_n doit être compris entre 1 et candidate_k")
        delegate, initialization_ms = self._load_delegate()
        documents, timings = delegate.rerank_with_timings(query, top_n=top_n)
        if initialization_ms:
            timings["lazy_full_retriever_initialization_ms"] = initialization_ms
        return documents, timings

    def invoke(self, query: str) -> list[Document]:
        documents, _ = self.rerank_with_timings(query, top_n=self.top_n)
        return documents

    def close(self) -> None:
        with self._delegate_lock:
            if self._closed:
                return
            self._closed = True
            if self._delegate is not None:
                self._delegate.close()
                self._delegate = None
            self._exact_retriever = None


def create_hybrid_reranker(
    *,
    candidate_k: int = settings.candidate_k,
    top_n: int = settings.top_n,
    model_name: str | None = None,
    bm25_retriever: Any | None = None,
) -> HybridCrossEncoderReranker:
    """Build one reusable hybrid retriever and cross-encoder reranker.

    The dense/BM25/RRF stage returns up to ``candidate_k`` documents. LangChain's
    ``CrossEncoderReranker`` scores each query-document pair and keeps ``top_n``.
    Call :meth:`HybridCrossEncoderReranker.rerank` with a different ``top_n`` to
    change the cutoff without loading another cross-encoder model.
    """
    if candidate_k < 1:
        raise ValueError("candidate_k doit être supérieur ou égal à 1")
    if top_n < 1 or top_n > candidate_k:
        raise ValueError("top_n doit être compris entre 1 et candidate_k")

    initialize_torch_runtime()

    # Import lazily so dense/BM25/hybrid retrieval remains usable before the
    # optional LangChain community dependency is installed.
    from langchain_community.cross_encoders import HuggingFaceCrossEncoder

    initialization_timings: dict[str, float] = {}
    selected_model = model_name or settings.reranker_model
    started = time.perf_counter()
    cross_encoder = HuggingFaceCrossEncoder(
        model_name=selected_model,
    )
    initialization_timings["cross_encoder_model_initialization_ms"] = (
        time.perf_counter() - started
    ) * 1000
    started = time.perf_counter()
    candidate_retriever = create_hybrid_retriever(
        top_k=top_n,
        candidate_k=candidate_k,
        return_candidates=True,
        bm25_retriever=bm25_retriever,
    )
    initialization_timings.update(candidate_retriever.initialization_timings_ms)
    initialization_timings["hybrid_retriever_initialization_ms"] = (
        time.perf_counter() - started
    ) * 1000
    return HybridCrossEncoderReranker(
        candidate_retriever=candidate_retriever,
        cross_encoder=cross_encoder,
        candidate_k=candidate_k,
        top_n=top_n,
        reranker_batch_size=settings.reranker_batch_size,
        initialization_timings_ms=initialization_timings,
    )


def create_lazy_hybrid_reranker(
    *,
    candidate_k: int = settings.candidate_k,
    top_n: int = settings.top_n,
) -> LazyHybridCrossEncoderReranker:
    """Create a service that defers BGE and Cross-Encoder loading until needed."""
    return LazyHybridCrossEncoderReranker(candidate_k=candidate_k, top_n=top_n)
