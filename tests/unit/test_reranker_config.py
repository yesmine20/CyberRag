"""Tests for centralized retrieval and Cross-Encoder runtime settings."""

import ast
import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pytest
from langchain_core.documents import Document

from src.config import Settings, settings
from src.rag.generation import CyberRAGChain, create_rag_chain
from src.rag.hybrid_retriever import (
    HybridCTIRetriever,
    create_hybrid_retriever,
)
from src.rag.reranker import (
    HybridCrossEncoderReranker,
    LazyHybridCrossEncoderReranker,
    create_hybrid_reranker,
    create_lazy_hybrid_reranker,
)


def test_runtime_settings_have_positive_values() -> None:
    configured = Settings(
        torch_num_threads=8,
        torch_num_interop_threads=6,
        reranker_batch_size=32,
    )

    assert configured.torch_num_threads == 8
    assert configured.torch_num_interop_threads == 6
    assert configured.reranker_batch_size == 32


def test_settings_reject_top_n_above_candidate_k() -> None:
    with pytest.raises(ValueError, match="TOP_N.*CANDIDATE_K"):
        Settings(candidate_k=4, top_n=5)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("torch_num_threads", 0),
        ("torch_num_interop_threads", -1),
        ("reranker_batch_size", 0),
    ],
)
def test_settings_reject_non_positive_runtime_values(name: str, value: int) -> None:
    with pytest.raises(ValueError, match="entiers positifs"):
        Settings(**{name: value})


def test_config_module_does_not_import_torch() -> None:
    path = Path("src/config.py")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots = {node.module.split(".", maxsplit=1)[0]}
        else:
            continue
        assert "torch" not in roots


@pytest.mark.parametrize(
    ("factory", "parameter"),
    [
        (CyberRAGChain, "candidate_k"),
        (CyberRAGChain, "top_n"),
        (create_rag_chain, "candidate_k"),
        (create_rag_chain, "top_n"),
        (HybridCTIRetriever, "candidate_k"),
        (create_hybrid_retriever, "candidate_k"),
        (HybridCrossEncoderReranker, "candidate_k"),
        (HybridCrossEncoderReranker, "top_n"),
        (create_hybrid_reranker, "candidate_k"),
        (create_hybrid_reranker, "top_n"),
        (LazyHybridCrossEncoderReranker, "candidate_k"),
        (LazyHybridCrossEncoderReranker, "top_n"),
        (create_lazy_hybrid_reranker, "candidate_k"),
        (create_lazy_hybrid_reranker, "top_n"),
    ],
)
def test_factory_defaults_follow_settings(factory, parameter: str) -> None:
    signature = inspect.signature(factory)
    expected = settings.candidate_k if parameter == "candidate_k" else settings.top_n

    assert signature.parameters[parameter].default == expected


def test_reranker_passes_batch_size_and_preserves_score_order() -> None:
    documents = [
        Document(id="chunk-low", page_content="lower score"),
        Document(id="chunk-high", page_content="higher score"),
    ]
    candidate_retriever = Mock()
    candidate_retriever.retrieve_with_timings.return_value = (documents, {})

    client = Mock()
    client.predict.return_value = np.asarray([[0.9, 0.1], [0.2, 0.8]])
    cross_encoder = SimpleNamespace(client=client)
    reranker = HybridCrossEncoderReranker(
        candidate_retriever=candidate_retriever,
        cross_encoder=cross_encoder,
        candidate_k=2,
        top_n=2,
        reranker_batch_size=7,
    )

    ranked, _ = reranker.rerank_with_timings("question", top_n=2)

    client.predict.assert_called_once_with(
        [("question", "lower score"), ("question", "higher score")],
        batch_size=7,
    )
    assert [document.id for document in ranked] == ["chunk-high", "chunk-low"]


def test_reranker_keeps_compatibility_with_score_only_cross_encoders() -> None:
    documents = [
        Document(id="chunk-a", page_content="first"),
        Document(id="chunk-b", page_content="second"),
    ]
    candidate_retriever = Mock()
    candidate_retriever.retrieve_with_timings.return_value = (documents, {})
    cross_encoder = SimpleNamespace(score=Mock(return_value=[0.2, 0.8]))
    reranker = HybridCrossEncoderReranker(
        candidate_retriever=candidate_retriever,
        cross_encoder=cross_encoder,
        candidate_k=2,
        top_n=2,
    )

    ranked, _ = reranker.rerank_with_timings("question", top_n=2)

    cross_encoder.score.assert_called_once_with(
        [("question", "first"), ("question", "second")]
    )
    assert [document.id for document in ranked] == ["chunk-b", "chunk-a"]
