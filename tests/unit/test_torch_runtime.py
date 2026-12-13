"""Tests for lazy, process-wide PyTorch runtime initialization."""

import ast
import builtins
import importlib
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

from src.config import settings
from src.rag import embeddings as embeddings_module
from src.rag import reranker as reranker_module
from src.rag import runtime as runtime_module


@pytest.fixture(autouse=True)
def reset_runtime_state(monkeypatch):
    monkeypatch.setattr(runtime_module, "_initialized", False)


def _fake_torch(*, events=None, interop_error=None):
    calls = {"interop": [], "intra": []}
    module = ModuleType("torch")

    def set_interop(value):
        if events is not None:
            events.append("set_interop")
        calls["interop"].append(value)
        if interop_error is not None:
            raise interop_error

    def set_intra(value):
        if events is not None:
            events.append("set_intra")
        calls["intra"].append(value)

    module.set_num_interop_threads = set_interop
    module.set_num_threads = set_intra
    module.get_num_interop_threads = lambda: calls["interop"][-1]
    module.get_num_threads = lambda: calls["intra"][-1]
    return module, calls


def test_runtime_module_does_not_import_torch_at_module_scope():
    path = Path("src/rag/runtime.py")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    module_scope_imports = [
        node
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ]

    assert all(
        not any(
            alias.name.split(".", maxsplit=1)[0] == "torch"
            for alias in node.names
        )
        for node in module_scope_imports
    )


def test_torch_import_is_deferred_until_initializer_call(monkeypatch):
    fake_torch, _ = _fake_torch()
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    original_import = builtins.__import__
    imports = []

    def tracking_import(name, *args, **kwargs):
        if name == "torch":
            imports.append(name)
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", tracking_import)
    importlib.reload(runtime_module)

    assert imports == []
    runtime_module.initialize_torch_runtime()
    assert imports == ["torch"]


def test_runtime_initializes_lazily_in_order_with_settings(monkeypatch):
    events = []
    fake_torch, calls = _fake_torch(events=events)
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    runtime_module.initialize_torch_runtime()

    assert calls == {
        "interop": [settings.torch_num_interop_threads],
        "intra": [settings.torch_num_threads],
    }
    assert events == ["set_interop", "set_intra"]
    assert runtime_module._initialized is True


def test_runtime_repeated_calls_apply_settings_once(monkeypatch):
    fake_torch, calls = _fake_torch()
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    runtime_module.initialize_torch_runtime()
    runtime_module.initialize_torch_runtime()

    assert calls == {
        "interop": [settings.torch_num_interop_threads],
        "intra": [settings.torch_num_threads],
    }


def test_runtime_concurrent_calls_apply_settings_once(monkeypatch):
    fake_torch, calls = _fake_torch()
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: runtime_module.initialize_torch_runtime(), range(24)))

    assert calls == {
        "interop": [settings.torch_num_interop_threads],
        "intra": [settings.torch_num_threads],
    }


def test_runtime_failure_is_explicit_and_does_not_mark_initialized(monkeypatch):
    fake_torch, _ = _fake_torch(interop_error=RuntimeError("already started"))
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    with pytest.raises(RuntimeError, match="Impossible d'initialiser le runtime PyTorch"):
        runtime_module.initialize_torch_runtime()

    assert runtime_module._initialized is False


def test_exact_cve_lookup_does_not_initialize_torch(monkeypatch):
    initialize = Mock(side_effect=AssertionError("must remain lazy"))
    monkeypatch.setattr(reranker_module, "initialize_torch_runtime", initialize)
    lazy = reranker_module.LazyHybridCrossEncoderReranker.__new__(
        reranker_module.LazyHybridCrossEncoderReranker
    )
    exact_retriever = Mock()
    exact_retriever.retrieve_exact_cves_with_timings.return_value = (["doc"], {})
    lazy._closed = False
    lazy._delegate = None
    lazy._exact_retriever = exact_retriever

    result = lazy.retrieve_exact_cves_with_timings(("CVE-2021-41617",))

    assert result == (["doc"], {})
    initialize.assert_not_called()


def test_embeddings_initialize_runtime_before_model_construction(monkeypatch):
    events = []
    monkeypatch.setattr(
        embeddings_module,
        "initialize_torch_runtime",
        lambda: events.append("runtime"),
    )
    monkeypatch.setattr(
        embeddings_module,
        "HuggingFaceEmbeddings",
        lambda **kwargs: events.append("embedding_model") or kwargs,
    )

    embeddings_module.create_embeddings()

    assert events == ["runtime", "embedding_model"]


def test_cross_encoder_initializes_runtime_before_model_construction(monkeypatch):
    events = []
    fake_cross_encoders = ModuleType("langchain_community.cross_encoders")
    fake_cross_encoders.HuggingFaceCrossEncoder = lambda **kwargs: (
        events.append("cross_encoder") or SimpleNamespace(**kwargs)
    )
    monkeypatch.setitem(sys.modules, "langchain_community.cross_encoders", fake_cross_encoders)
    monkeypatch.setattr(
        reranker_module,
        "initialize_torch_runtime",
        lambda: events.append("runtime"),
    )
    monkeypatch.setattr(
        reranker_module,
        "create_hybrid_retriever",
        lambda **kwargs: SimpleNamespace(initialization_timings_ms={}),
    )

    reranker_module.create_hybrid_reranker(candidate_k=1, top_n=1)

    assert events == ["runtime", "cross_encoder"]
