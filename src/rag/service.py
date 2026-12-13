"""Public application interface for running CyberRAG queries."""

from __future__ import annotations

import logging
from typing import Any

from src.rag.generation import RAGResponse

logger = logging.getLogger(__name__)


class RAGService:
    """Wrap a caller-owned RAG engine for application use."""

    def __init__(self, engine: Any) -> None:
        if engine is None:
            raise ValueError("Un moteur RAG créé par l'appelant doit être injecté.")
        self.engine = engine
        self.initialization_timings_ms = getattr(
            self.engine, "initialization_timings_ms", {}
        )
        self._closed = False

    @property
    def is_closed(self) -> bool:
        """Return True if the service has been closed."""
        return self._closed

    def __enter__(self) -> RAGService:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def ask(
        self,
        question: str,
        *,
        conversation_history: list[dict[str, str]] | None = None,
        source_type_filter: list[str] | None = None,
    ) -> RAGResponse:
        """Return a structured RAG result for one question."""
        if self._closed:
            raise RuntimeError("Le service RAG est fermé.")
        if not isinstance(question, str) or not question.strip():
            raise ValueError("La question doit être une chaîne non vide.")
        try:
            return self.engine.invoke(
                question,
                conversation_history=conversation_history,
                source_type_filter=source_type_filter,
            )
        except ValueError:
            raise
        except Exception as exc:
            logger.exception("Échec d'une requête RAG.")
            return RAGResponse(
                answer="⚠️ **Erreur interne du moteur RAG** : la requête n'a pas pu être exécutée.",
                sources=[],
                citation_warnings=["Erreur interne — aucune réponse générée."],
                timings_ms={},
                retrieved_contexts=[],
                is_success=False,
                error_message=str(exc),
            )

    def invoke(
        self,
        question: str,
        *,
        conversation_history: list[dict[str, str]] | None = None,
        source_type_filter: list[str] | None = None,
    ) -> RAGResponse:
        """Compatibility alias used by application callers."""
        return self.ask(
            question,
            conversation_history=conversation_history,
            source_type_filter=source_type_filter,
        )

    def close(self) -> None:
        """Close the service without closing its caller-owned engine."""
        if self._closed:
            return
        self._closed = True


def ask_question(
    question: str,
    *,
    engine: Any,
    conversation_history: list[dict[str, str]] | None = None,
    source_type_filter: list[str] | None = None,
) -> RAGResponse:
    """Run one RAG query using a caller-owned engine.

    The caller creates and closes the engine; this function only invokes it.
    """
    if not isinstance(question, str) or not question.strip():
        raise ValueError("La question doit être une chaîne non vide.")
    if engine is None:
        raise ValueError("Un moteur RAG créé par l'appelant doit être fourni.")

    try:
        return engine.invoke(
            question,
            conversation_history=conversation_history,
            source_type_filter=source_type_filter,
        )
    except ValueError:
        raise
    except Exception as exc:
        logger.exception("Échec d'une requête RAG.")
        return RAGResponse(
            answer="⚠️ **Erreur interne du moteur RAG** : la requête n'a pas pu être exécutée.",
            sources=[],
            citation_warnings=["Erreur interne — aucune réponse générée."],
            timings_ms={},
            retrieved_contexts=[],
            is_success=False,
            error_message=str(exc),
        )
