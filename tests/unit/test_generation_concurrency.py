"""Concurrency tests for CyberRAGChain invocation and shutdown lifecycle."""

from concurrent.futures import ThreadPoolExecutor
import sys
from threading import Barrier, Condition, Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from langchain_core.documents import Document
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda

import src.rag.generation as generation
from src.rag.generation import CyberRAGChain


class _FakeRetriever:
    initialization_timings_ms: dict[str, float] = {}

    def __init__(
        self,
        *,
        documents: list[Document] | None = None,
        retrieval_started: Event | None = None,
        allow_retrieval: Event | None = None,
        close_started: Event | None = None,
        allow_close: Event | None = None,
        close_error: Exception | None = None,
        retrieval_error: Exception | None = None,
    ) -> None:
        self.documents = documents or []
        self.retrieval_started = retrieval_started
        self.allow_retrieval = allow_retrieval
        self.close_started = close_started
        self.allow_close = allow_close
        self.close_error = close_error
        self.retrieval_error = retrieval_error
        self.close_calls = 0

    def rerank_with_timings(self, _query: str, *, top_n: int):
        if self.retrieval_started is not None:
            self.retrieval_started.set()
        if self.allow_retrieval is not None:
            assert self.allow_retrieval.wait(timeout=5)
        if self.retrieval_error is not None:
            raise self.retrieval_error
        return self.documents[:top_n], {}

    def close(self) -> None:
        self.close_calls += 1
        if self.close_started is not None:
            self.close_started.set()
        if self.allow_close is not None:
            assert self.allow_close.wait(timeout=5)
        if self.close_error is not None:
            raise self.close_error


def _document() -> Document:
    return Document(
        page_content="La source fournit une mesure de sécurité.",
        metadata={"chunk_id": "chunk-1", "source_type": "cisa_advisory"},
    )


def _make_chain(
    monkeypatch: pytest.MonkeyPatch, retriever: _FakeRetriever
) -> CyberRAGChain:
    fake_llm = RunnableLambda(lambda _prompt: AIMessage(content="Réponse [S1]."))
    monkeypatch.setitem(
        sys.modules,
        "langchain_groq",
        SimpleNamespace(ChatGroq=Mock(return_value=fake_llm)),
    )
    monkeypatch.setattr(generation, "trace_stage", lambda _name, operation, **_kwargs: operation())
    monkeypatch.setattr(generation, "flush_traces", Mock())
    monkeypatch.setattr(generation.gc, "collect", Mock(return_value=0))
    return CyberRAGChain(retriever=retriever, groq_api_key="unit-test-key")


def _wait_until_closing(chain: CyberRAGChain) -> None:
    with chain._lifecycle_condition:
        assert chain._lifecycle_condition.wait_for(
            lambda: chain._lifecycle_state == "closing", timeout=5
        )


def test_close_waits_for_active_retrieval_and_rejects_new_invocations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    retrieval_started = Event()
    allow_retrieval = Event()
    retriever = _FakeRetriever(
        retrieval_started=retrieval_started,
        allow_retrieval=allow_retrieval,
    )
    chain = _make_chain(monkeypatch, retriever)

    with ThreadPoolExecutor(max_workers=2) as executor:
        invocation = executor.submit(chain.invoke, "Question générale")
        assert retrieval_started.wait(timeout=5)
        closing = executor.submit(chain.close)
        _wait_until_closing(chain)

        assert chain.is_closed
        assert not closing.done()
        assert retriever.close_calls == 0
        with pytest.raises(RuntimeError, match="fermée ou en cours de fermeture"):
            chain.invoke("Nouvelle question")

        allow_retrieval.set()
        response = invocation.result(timeout=5)
        closing.result(timeout=5)

    assert response.is_success
    assert retriever.close_calls == 1
    assert chain.is_closed


def test_close_waits_for_active_llm_generation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generation_started = Event()
    allow_generation = Event()
    retriever = _FakeRetriever(documents=[_document()])
    chain = _make_chain(monkeypatch, retriever)

    class _BlockingGeneration:
        def invoke(self, _prompt):
            generation_started.set()
            assert allow_generation.wait(timeout=5)
            return AIMessage(content="Réponse fondée sur la source [S1].")

    chain.generation_chain = _BlockingGeneration()

    with ThreadPoolExecutor(max_workers=2) as executor:
        invocation = executor.submit(chain.invoke, "Question sur la source")
        assert generation_started.wait(timeout=5)
        closing = executor.submit(chain.close)
        _wait_until_closing(chain)

        assert chain.is_closed
        assert not closing.done()
        assert retriever.close_calls == 0
        allow_generation.set()
        response = invocation.result(timeout=5)
        closing.result(timeout=5)

    assert response.is_success
    assert retriever.close_calls == 1
    assert chain.generation_chain is None


def test_concurrent_invocations_are_not_serialized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    both_retrievals_started = Barrier(2)

    class _ParallelRetriever(_FakeRetriever):
        def rerank_with_timings(self, _query: str, *, top_n: int):
            both_retrievals_started.wait(timeout=5)
            return [], {}

    chain = _make_chain(monkeypatch, _ParallelRetriever())

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(chain.invoke, "Question un")
        second = executor.submit(chain.invoke, "Question deux")
        assert first.result(timeout=5).is_success
        assert second.result(timeout=5).is_success

    chain.close()


def test_invocation_exception_releases_admission_for_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    retriever = _FakeRetriever(retrieval_error=RuntimeError("retrieval failed"))
    chain = _make_chain(monkeypatch, retriever)

    response = chain.invoke("Question en échec")
    assert not response.is_success
    assert response.error_message == "retrieval failed"

    retriever.retrieval_error = None
    assert chain.invoke("Question après échec").is_success
    chain.close()

    assert retriever.close_calls == 1
    assert chain.is_closed


def test_simultaneous_close_calls_wait_for_one_cleanup_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    close_started = Event()
    allow_close = Event()
    second_close_waiting = Event()
    retriever = _FakeRetriever(
        close_started=close_started,
        allow_close=allow_close,
    )
    chain = _make_chain(monkeypatch, retriever)

    class _ObservedCondition(Condition):
        def wait(self, timeout=None):
            second_close_waiting.set()
            return super().wait(timeout)

    chain._lifecycle_condition = _ObservedCondition()

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_close = executor.submit(chain.close)
        assert close_started.wait(timeout=5)
        second_close = executor.submit(chain.close)
        assert second_close_waiting.wait(timeout=5)
        assert not first_close.done()
        assert not second_close.done()

        allow_close.set()
        first_close.result(timeout=5)
        second_close.result(timeout=5)

    assert retriever.close_calls == 1
    assert chain.is_closed


def test_retriever_close_error_still_releases_other_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    close_error = RuntimeError("retriever cleanup failed")
    retriever = _FakeRetriever(close_error=close_error)
    chain = _make_chain(monkeypatch, retriever)
    with pytest.raises(RuntimeError, match="retriever cleanup failed") as exc_info:
        chain.close()

    assert exc_info.value is close_error
    assert retriever.close_calls == 1
    assert chain.is_closed
    assert chain.retriever is None
    assert chain.generation_chain is None
    assert chain.output_parser is None
    assert chain.llm is None
    with pytest.raises(RuntimeError, match="retriever cleanup failed"):
        chain.close()

def test_simultaneous_close_waiters_receive_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    close_started = Event()
    allow_close = Event()
    second_close_waiting = Event()
    close_error = RuntimeError("shared retriever cleanup failed")
    retriever = _FakeRetriever(
        close_started=close_started,
        allow_close=allow_close,
        close_error=close_error,
    )
    chain = _make_chain(monkeypatch, retriever)

    class _ObservedCondition(Condition):
        def wait(self, timeout=None):
            second_close_waiting.set()
            return super().wait(timeout)

    chain._lifecycle_condition = _ObservedCondition()

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_close = executor.submit(chain.close)
        assert close_started.wait(timeout=5)
        second_close = executor.submit(chain.close)
        assert second_close_waiting.wait(timeout=5)
        allow_close.set()

        for future in (first_close, second_close):
            with pytest.raises(
                RuntimeError, match="shared retriever cleanup failed"
            ) as exc_info:
                future.result(timeout=5)
            assert exc_info.value is close_error

    assert retriever.close_calls == 1
    assert chain.is_closed


def test_close_from_inside_invocation_is_rejected_without_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    retriever = _FakeRetriever(documents=[_document()])
    chain = _make_chain(monkeypatch, retriever)

    class _ReentrantGeneration:
        def invoke(self, _prompt):
            chain.close()
            return AIMessage(content="Unreachable")

    chain.generation_chain = _ReentrantGeneration()

    response = chain.invoke("Question avec fermeture réentrante")

    assert not response.is_success
    assert "depuis une invocation" in str(response.error_message)
    assert not chain.is_closed
    chain.close()
    assert retriever.close_calls == 1
