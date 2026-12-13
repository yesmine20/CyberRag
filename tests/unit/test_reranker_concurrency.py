"""Concurrency tests for lazy Cross-Encoder delegate initialization."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Lock, current_thread
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.rag.reranker import LazyHybridCrossEncoderReranker


def _lazy_reranker() -> LazyHybridCrossEncoderReranker:
    reranker = LazyHybridCrossEncoderReranker.__new__(
        LazyHybridCrossEncoderReranker
    )
    reranker._delegate = None
    reranker._delegate_lock = Lock()
    reranker._exact_retriever = Mock(name="exact_retriever")
    reranker.initialization_timings_ms = {"exact_lookup_ms": 1.0}
    reranker.candidate_k = 10
    reranker.top_n = 5
    reranker._closed = False
    return reranker


def _delegate() -> SimpleNamespace:
    return SimpleNamespace(
        initialization_timings_ms={"cross_encoder_init_ms": 2.0},
        close=Mock(),
    )


class _CountingLock:
    """Expose when every concurrent caller has attempted the same lock."""

    def __init__(self, expected_attempts: int) -> None:
        self._lock = Lock()
        self._counter_lock = Lock()
        self._attempts = 0
        self.all_attempts_seen = Event()
        self.expected_attempts = expected_attempts

    def __enter__(self):
        with self._counter_lock:
            self._attempts += 1
            if self._attempts == self.expected_attempts:
                self.all_attempts_seen.set()
        self._lock.acquire()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._lock.release()


def test_concurrent_first_load_builds_one_shared_delegate(monkeypatch):
    reranker = _lazy_reranker()
    build_started = Event()
    allow_build_to_finish = Event()
    start_calls = Barrier(9)
    delegate_lock = _CountingLock(expected_attempts=8)
    reranker._delegate_lock = delegate_lock
    delegate = _delegate()

    def build(**kwargs):
        build_started.set()
        assert allow_build_to_finish.wait(timeout=5)
        return delegate

    factory = Mock(side_effect=build)
    monkeypatch.setattr("src.rag.reranker.create_hybrid_reranker", factory)

    def load():
        start_calls.wait(timeout=5)
        return reranker._load_delegate()

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(load) for _ in range(8)]
        start_calls.wait(timeout=5)
        assert build_started.wait(timeout=5)
        assert delegate_lock.all_attempts_seen.wait(timeout=5)
        assert reranker._delegate is None
        factory.assert_called_once()
        allow_build_to_finish.set()
        results = [future.result(timeout=5) for future in futures]

    factory.assert_called_once()
    assert all(result[0] is delegate for result in results)
    assert reranker._delegate is delegate
    assert reranker._exact_retriever is None


def test_delegate_is_not_published_until_construction_finishes(monkeypatch):
    reranker = _lazy_reranker()
    build_started = Event()
    allow_build_to_finish = Event()
    delegate = _delegate()

    def build(**kwargs):
        build_started.set()
        assert allow_build_to_finish.wait(timeout=5)
        return delegate

    monkeypatch.setattr("src.rag.reranker.create_hybrid_reranker", build)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(reranker._load_delegate)
        assert build_started.wait(timeout=5)
        assert reranker._delegate is None
        assert "lazy_full_retriever_initialization_ms" not in (
            reranker.initialization_timings_ms
        )
        allow_build_to_finish.set()
        loaded, _ = future.result(timeout=5)

    assert loaded is delegate
    assert reranker._delegate is delegate


def test_failed_build_keeps_exact_retriever_and_later_call_retries(monkeypatch):
    reranker = _lazy_reranker()
    exact_retriever = reranker._exact_retriever
    delegate = _delegate()
    factory = Mock(side_effect=[RuntimeError("load failed"), delegate])
    monkeypatch.setattr("src.rag.reranker.create_hybrid_reranker", factory)

    with pytest.raises(RuntimeError, match="load failed"):
        reranker._load_delegate()

    assert reranker._delegate is None
    assert reranker._exact_retriever is exact_retriever
    assert "cross_encoder_init_ms" not in reranker.initialization_timings_ms

    loaded, _ = reranker._load_delegate()

    assert loaded is delegate
    assert reranker._delegate is delegate
    assert reranker._exact_retriever is None
    assert factory.call_count == 2


def test_close_waits_for_build_and_prevents_loading_after_close(monkeypatch):
    reranker = _lazy_reranker()
    build_started = Event()
    allow_build_to_finish = Event()
    delegate = _delegate()

    def build(**kwargs):
        build_started.set()
        assert allow_build_to_finish.wait(timeout=5)
        return delegate

    factory = Mock(side_effect=build)
    monkeypatch.setattr("src.rag.reranker.create_hybrid_reranker", factory)

    class _ObservedLock:
        def __init__(self) -> None:
            self._lock = Lock()
            self.close_attempted = Event()

        def __enter__(self):
            if current_thread().name.startswith("reranker-close"):
                self.close_attempted.set()
            self._lock.acquire()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self._lock.release()

    delegate_lock = _ObservedLock()
    reranker._delegate_lock = delegate_lock

    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="reranker-load") as loader, \
         ThreadPoolExecutor(max_workers=1, thread_name_prefix="reranker-close") as closer:
        load_future = loader.submit(reranker._load_delegate)
        assert build_started.wait(timeout=5)
        close_future = closer.submit(reranker.close)
        assert delegate_lock.close_attempted.wait(timeout=5)
        assert not close_future.done()

        allow_build_to_finish.set()
        loaded, _ = load_future.result(timeout=5)
        close_future.result(timeout=5)

    assert loaded is delegate
    assert reranker._closed is True
    assert reranker._delegate is None
    assert reranker._exact_retriever is None
    delegate.close.assert_called_once()
    factory.assert_called_once()

    with pytest.raises(RuntimeError, match="reranker CyberRAG est fermé"):
        reranker._load_delegate()
    factory.assert_called_once()
