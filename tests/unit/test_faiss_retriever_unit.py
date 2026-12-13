
"""Unit tests for the native FAISS retriever."""

from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pytest
from langchain_core.documents import Document

import src.rag.retriever as retriever_module
from src.rag.retriever import FaissCTIRetriever


class FakeEmbeddings:
    def __init__(self, vector):
        self.vector = vector
        self.received_query = None

    def embed_query(self, query):
        self.received_query = query
        return self.vector


class FakeFaissIndex:
    def __init__(self, dimension=2, scores=None, vector_ids=None):
        self.d = dimension
        self.scores = (
            np.array([scores], dtype=np.float32)
            if scores is not None
            else np.array([[0.95, 0.80]], dtype=np.float32)
        )
        self.vector_ids = (
            np.array([vector_ids], dtype=np.int64)
            if vector_ids is not None
            else np.array([[1, 0]], dtype=np.int64)
        )
        self.received_vector = None
        self.received_k = None

    def search(self, vector, k):
        self.received_vector = vector
        self.received_k = k
        return self.scores, self.vector_ids


@pytest.fixture
def documents_by_id():
    return {
        0: Document(
            page_content="Document A",
            metadata={"chunk_id": "A"},
        ),
        1: Document(
            page_content="Document B",
            metadata={"chunk_id": "B"},
        ),
    }


@pytest.fixture
def faiss_retriever(documents_by_id):
    index = FakeFaissIndex(
        scores=[0.95, 0.80, 0.0],
        vector_ids=[1, -1, 0],
    )
    embeddings = FakeEmbeddings([0.6, 0.8])

    return FaissCTIRetriever.model_validate(
        {
            "index": index,
            "documents_by_vector_id": documents_by_id,
            "embeddings": embeddings,
            "top_k": 3,
        }
    )


def test_search_returns_documents_and_similarity_scores(faiss_retriever):
    results, timings = faiss_retriever.search_with_timings("test query")

    assert len(results) == 2
    assert results[0].page_content == "Document B"
    assert results[1].page_content == "Document A"

    assert results[0].metadata["similarity_score"] == pytest.approx(0.95)
    assert results[1].metadata["similarity_score"] == pytest.approx(0.0)

    assert "query_embedding_ms" in timings
    assert "faiss_search_and_mapping_ms" in timings

    assert faiss_retriever.index.received_k == 3
    assert faiss_retriever.embeddings.received_query == "test query"


def test_search_uses_a_normalized_query_vector(faiss_retriever):
    faiss_retriever.search_with_timings("test query")

    searched_vector = faiss_retriever.index.received_vector

    assert searched_vector.shape == (1, 2)
    assert searched_vector.dtype == np.float32
    assert np.linalg.norm(searched_vector[0]) == pytest.approx(1.0)


def test_search_returns_empty_for_blank_query(faiss_retriever):
    results, timings = faiss_retriever.search_with_timings("   ")

    assert results == []
    assert timings == {}
    assert faiss_retriever.embeddings.received_query is None
    assert faiss_retriever.index.received_vector is None


def test_search_rejects_wrong_embedding_dimension(faiss_retriever):
    faiss_retriever.embeddings.vector = [1.0, 0.0, 0.0]

    with pytest.raises(ValueError, match="Dimension de requête"):
        faiss_retriever.search_with_timings("test query")


def test_search_rejects_non_vector_embedding(faiss_retriever):
    faiss_retriever.embeddings.vector = [[0.6, 0.8]]

    with pytest.raises(ValueError, match="Embedding de requête invalide"):
        faiss_retriever.search_with_timings("test query")


def test_search_rejects_non_finite_embedding(faiss_retriever):
    faiss_retriever.embeddings.vector = [float("nan"), 0.0]

    with pytest.raises(ValueError, match="valeurs non finies"):
        faiss_retriever.search_with_timings("test query")


def test_search_rejects_non_normalized_embedding(faiss_retriever):
    faiss_retriever.embeddings.vector = [2.0, 0.0]

    with pytest.raises(ValueError, match="n'est pas normalisé"):
        faiss_retriever.search_with_timings("test query")


def test_search_rejects_missing_document_metadata(faiss_retriever):
    faiss_retriever.index.vector_ids = np.array([[42]], dtype=np.int64)
    faiss_retriever.index.scores = np.array([[0.95]], dtype=np.float32)

    with pytest.raises(ValueError, match="Aucune métadonnée"):
        faiss_retriever.search_with_timings("test query")


def test_search_does_not_modify_original_documents(faiss_retriever):
    original_document = faiss_retriever.documents_by_vector_id[1]

    results, _ = faiss_retriever.search_with_timings("test query")

    assert "similarity_score" not in original_document.metadata
    assert "similarity_score" in results[0].metadata
    assert results[0] is not original_document


def test_create_retriever_rejects_invalid_top_k(monkeypatch):
    load_index = Mock()
    create_embeddings = Mock()

    monkeypatch.setattr(retriever_module, "load_faiss_index", load_index)
    monkeypatch.setattr(retriever_module, "create_embeddings", create_embeddings)

    with pytest.raises(ValueError, match="top_k"):
        retriever_module.create_retriever(top_k=0)

    load_index.assert_not_called()
    create_embeddings.assert_not_called()


def test_create_retriever_initializes_components(monkeypatch):
    index = FakeFaissIndex()
    embeddings = FakeEmbeddings([0.6, 0.8])
    documents = {
        0: Document(page_content="Document A", metadata={"chunk_id": "A"})
    }

    loaded_index = SimpleNamespace(
        index=index,
        documents_by_vector_id=documents,
    )

    load_index = Mock(return_value=loaded_index)
    create_embeddings = Mock(return_value=embeddings)

    monkeypatch.setattr(retriever_module, "load_faiss_index", load_index)
    monkeypatch.setattr(retriever_module, "create_embeddings", create_embeddings)

    result = retriever_module.create_retriever(top_k=4)

    assert isinstance(result, FaissCTIRetriever)
    assert result.index is index
    assert result.embeddings is embeddings
    assert result.documents_by_vector_id == documents
    assert result.top_k == 4

    assert result.initialization_timings_ms[
        "faiss_index_and_metadata_load_ms"
    ] >= 0

    assert result.initialization_timings_ms[
        "embedding_model_initialization_ms"
    ] >= 0

    load_index.assert_called_once()
    create_embeddings.assert_called_once()
