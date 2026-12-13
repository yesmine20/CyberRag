"""Phase 0 foundational tests: RAGService contract, error handling, config, and lifecycle."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.config import (
    Settings,
    _configured_groq_model,
    _configured_int,
    settings,
)
from src.rag.generation import NO_EVIDENCE_ANSWER, CyberRAGChain, RAGResponse
from src.rag.service import RAGService, ask_question


def _mock_doc(text: str, chunk_id: str, source_type: str = "cisa_advisory", cve_id: str = "") -> SimpleNamespace:
    return SimpleNamespace(
        id=chunk_id,
        page_content=text,
        metadata={"chunk_id": chunk_id, "source_type": source_type, "cve_id": cve_id},
    )


class TestRAGServiceContractAndLifecycle:
    """Validate RAGService interface contract and lifecycle."""

    def test_rag_service_lifecycle_context_manager(self) -> None:
        mock_engine = MagicMock()
        mock_engine.close = MagicMock()

        with RAGService(engine=mock_engine) as service:
            assert not service.is_closed

        assert service.is_closed
        mock_engine.close.assert_not_called()

    def test_rag_service_close_does_not_close_injected_engine(self) -> None:
        mock_engine = MagicMock()
        mock_engine.close = MagicMock()
        service = RAGService(engine=mock_engine)

        service.close()

        assert service.is_closed
        mock_engine.close.assert_not_called()

    def test_rag_service_rejects_invocations_when_closed(self) -> None:
        mock_engine = MagicMock()
        mock_engine.close = MagicMock()
        service = RAGService(engine=mock_engine)
        service.close()

        assert service.is_closed
        mock_engine.close.assert_not_called()
        with pytest.raises(RuntimeError, match="Le service RAG est fermé"):
            service.ask("Question après fermeture")

    def test_rag_service_validates_empty_question(self) -> None:
        mock_engine = MagicMock()
        service = RAGService(engine=mock_engine)

        with pytest.raises(ValueError, match="chaîne non vide"):
            service.ask("   ")

        with pytest.raises(ValueError, match="chaîne non vide"):
            service.ask("")

    def test_rag_service_ask_and_invoke_alias_behave_identically(self) -> None:
        mock_engine = MagicMock()
        expected = RAGResponse(
            answer="Réponse test",
            sources=[],
            citation_warnings=[],
            is_success=True,
        )
        mock_engine.invoke.return_value = expected

        service = RAGService(engine=mock_engine)
        resp_ask = service.ask("Quelle est la question ?")
        resp_invoke = service.invoke("Quelle est la question ?")

        assert resp_ask == expected
        assert resp_invoke == expected
        assert mock_engine.invoke.call_count == 2


class TestErrorDistinction:
    """Validate technical errors are cleanly distinguished from normal answers."""

    def test_technical_error_sets_is_success_false_and_error_message(self) -> None:
        mock_engine = MagicMock()
        mock_engine.invoke.side_effect = ConnectionError("Groq endpoint unreachable")

        service = RAGService(engine=mock_engine)
        response = service.ask("Que sait-on de CVE-2021-41617 ?")

        assert response is not None
        assert not response.is_success
        assert "Groq endpoint unreachable" in str(response.error_message)
        assert "Erreur interne" in response.answer

    def test_chain_invoke_marks_retrieval_exception_as_failure(self) -> None:
        mock_retriever = MagicMock()
        mock_retriever.rerank_with_timings.side_effect = RuntimeError(
            "retriever backend unavailable"
        )

        chain = CyberRAGChain(
            groq_api_key="mock-key",
            retriever=mock_retriever,
        )

        response = chain.invoke("Question sans CVE")

        assert not response.is_success
        assert response.error_message == "retriever backend unavailable"
        assert "Erreur interne" in response.answer

    def test_normal_abstention_preserves_is_success_true(self) -> None:
        mock_retriever = MagicMock()
        mock_retriever.rerank_with_timings.return_value = ([], {})

        chain = CyberRAGChain(
            groq_api_key="mock-key",
            retriever=mock_retriever,
        )

        response = chain.invoke("Question sans sources ?")

        assert response is not None
        assert response.is_success
        assert response.error_message is None
        assert response.answer == NO_EVIDENCE_ANSWER

    def test_ask_question_uses_injected_engine_without_closing_it(self) -> None:
        mock_engine = MagicMock()
        mock_engine.close = MagicMock()
        expected = RAGResponse(
            answer="Réponse ponctuelle",
            sources=[],
            citation_warnings=[],
            is_success=True,
        )
        mock_engine.invoke.return_value = expected
        history = [{"role": "user", "content": "Question précédente"}]
        source_filter = ["cisa_advisory"]

        resp = ask_question(
            "Question unique",
            engine=mock_engine,
            conversation_history=history,
            source_type_filter=source_filter,
        )

        assert resp == expected
        mock_engine.invoke.assert_called_once_with(
            "Question unique",
            conversation_history=history,
            source_type_filter=source_filter,
        )
        mock_engine.close.assert_not_called()

    def test_ask_question_converts_engine_exception_to_failure_response(self) -> None:
        mock_engine = MagicMock()
        mock_engine.close = MagicMock()
        mock_engine.invoke.side_effect = RuntimeError("engine unavailable")

        response = ask_question("Question unique", engine=mock_engine)

        assert not response.is_success
        assert response.error_message == "engine unavailable"
        assert "Erreur interne" in response.answer
        mock_engine.close.assert_not_called()

    def test_ask_question_requires_a_non_none_engine(self) -> None:
        with pytest.raises(ValueError, match="moteur RAG créé par l'appelant"):
            ask_question("Question unique", engine=None)


class TestConfigurationAndSettings:
    """Validate environment settings, fallbacks, and validation."""

    def test_configured_int_helper_with_valid_and_invalid_values(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TEST_NUM", "42")
        assert _configured_int("TEST_NUM", 10) == 42

        monkeypatch.setenv("TEST_INVALID", "-5")
        assert _configured_int("TEST_INVALID", 10) == 10

        monkeypatch.setenv("TEST_NAN", "not_a_number")
        assert _configured_int("TEST_NAN", 10) == 10

        monkeypatch.delenv("TEST_UNSET", raising=False)
        assert _configured_int("TEST_UNSET", 15) == 15

    def test_groq_model_default_and_environment_override(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GROQ_MODEL", raising=False)
        assert _configured_groq_model() == "openai/gpt-oss-20b"

        monkeypatch.setenv("GROQ_MODEL", "org/custom-model")
        assert _configured_groq_model() == "org/custom-model"
        assert Settings(groq_model=_configured_groq_model()).groq_model == "org/custom-model"

    def test_settings_have_no_provider_selection(self) -> None:
        assert not hasattr(settings, "llm_provider")

    def test_settings_frozen_dataclass(self) -> None:
        with pytest.raises(Exception):
            settings.top_k = 99  # type: ignore[misc]


class TestArchitectureAndImports:
    """Validate acyclic and clean imports across modules."""

    def test_no_circular_imports_in_src(self) -> None:
        import src.config
        # import src.document_loader
        import src.rag
        import src.rag.bm25_store
        import src.rag.embeddings
        import src.rag.generation
        import src.rag.hybrid_retriever
        import src.rag.reranker
        import src.rag.retriever
        import src.rag.service
        import src.rag.vector_store
        import src.text_processing

        assert src.rag.RAGService is not None
        assert src.rag.ask_question is not None
        assert src.config.settings is not None
