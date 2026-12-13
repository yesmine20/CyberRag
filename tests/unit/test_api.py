"""HTTP contract tests for the CyberRAG API with a simulated RAG service."""

from collections.abc import Iterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from src.api import main as api
from src.rag.generation import RAGResponse


@pytest.fixture
def rag_service() -> SimpleNamespace:
    return SimpleNamespace(
        is_closed=False,
        engine=SimpleNamespace(is_closed=False),
        ask=Mock(
            return_value=RAGResponse(answer="Réponse simulée.", sources=[], citation_warnings=[])
        ),
    )


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, rag_service: SimpleNamespace) -> Iterator[TestClient]:
    @asynccontextmanager
    async def test_lifespan(_app):
        yield

    create_engine = Mock(side_effect=AssertionError("The API tests must not create a RAG engine."))
    monkeypatch.setattr(api, "create_rag_chain", create_engine)
    monkeypatch.setattr(api.app.router, "lifespan_context", test_lifespan)
    monkeypatch.setattr(api.app.state, "rag_service", rag_service, raising=False)

    with TestClient(api.app, raise_server_exceptions=False) as test_client:
        yield test_client

    create_engine.assert_not_called()


def test_health(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_with_open_service_and_engine(client: TestClient) -> None:
    response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_ready_without_service(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(api.app.state, "rag_service")

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Le service RAG est indisponible."}


def test_ready_with_closed_service(client: TestClient, rag_service: SimpleNamespace) -> None:
    rag_service.is_closed = True

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Le service RAG est fermé."}


def test_ready_with_closed_engine(client: TestClient, rag_service: SimpleNamespace) -> None:
    rag_service.engine.is_closed = True

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Le moteur RAG est fermé ou en cours de fermeture."}


def test_ask_with_valid_question(client: TestClient, rag_service: SimpleNamespace) -> None:
    response = client.post("/ask", json={"question": "Une question valide"})

    assert response.status_code == 200
    assert response.json()["answer"] == "Réponse simulée."
    assert response.json()["is_success"] is True
    rag_service.ask.assert_called_once_with(
        "Une question valide", conversation_history=None, source_type_filter=None
    )


@pytest.mark.parametrize("body", [{"question": ""}, {}], ids=["empty", "missing"])
def test_ask_rejects_invalid_question(
    client: TestClient, rag_service: SimpleNamespace, body: dict[str, str]
) -> None:
    response = client.post("/ask", json=body)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "question"]
    rag_service.ask.assert_not_called()


def test_ask_forwards_history(client: TestClient, rag_service: SimpleNamespace) -> None:
    response = client.post(
        "/ask",
        json={
            "question": "Et ensuite ?",
            "conversation_history": [
                {"role": "user", "content": "Premier tour", "question": None},
                {"question": "Question précédente"},
            ],
        },
    )

    assert response.status_code == 200
    rag_service.ask.assert_called_once_with(
        "Et ensuite ?",
        conversation_history=[
            {"role": "user", "content": "Premier tour"},
            {"question": "Question précédente"},
        ],
        source_type_filter=None,
    )


def test_ask_forwards_source_filter(client: TestClient, rag_service: SimpleNamespace) -> None:
    source_types = ["cisa_advisory", "custom_source"]

    response = client.post("/ask", json={"question": "Une question", "source_type_filter": source_types})

    assert response.status_code == 200
    rag_service.ask.assert_called_once_with(
        "Une question", conversation_history=None, source_type_filter=source_types
    )


def test_ask_does_not_expose_retrieved_contexts(
    client: TestClient, rag_service: SimpleNamespace
) -> None:
    rag_service.ask.return_value = RAGResponse(
        answer="Réponse publique.",
        sources=[],
        citation_warnings=[],
        retrieved_contexts=["Contexte interne non public."],
    )

    response = client.post("/ask", json={"question": "Une question"})

    assert response.status_code == 200
    assert "retrieved_contexts" not in response.json()
    assert "Contexte interne non public." not in response.text


def test_ask_returns_500_when_service_raises(client: TestClient, rag_service: SimpleNamespace) -> None:
    rag_service.ask.side_effect = RuntimeError("Diagnostic interne du service")

    response = client.post("/ask", json={"question": "Une question"})

    assert response.status_code == 500
    assert "Diagnostic interne du service" not in response.text
    rag_service.ask.assert_called_once()


def test_ask_returns_500_for_unsuccessful_result(
    client: TestClient, rag_service: SimpleNamespace
) -> None:
    rag_service.ask.return_value = RAGResponse(
        answer="Échec technique.",
        sources=[],
        citation_warnings=[],
        is_success=False,
        error_message="Diagnostic interne du moteur",
    )

    response = client.post("/ask", json={"question": "Une question"})

    assert response.status_code == 500
    assert response.json() == {"detail": "La requête RAG a échoué."}


def test_ask_returns_200_for_abstention(client: TestClient, rag_service: SimpleNamespace) -> None:
    answer = "Je ne peux pas répondre à partir des sources récupérées."
    rag_service.ask.return_value = RAGResponse(answer=answer, sources=[], citation_warnings=[])

    response = client.post("/ask", json={"question": "Une question sans source"})

    assert response.status_code == 200
    assert response.json()["answer"] == answer
    assert response.json()["is_success"] is True
