"""Pydantic models for CyberRAG API requests and responses."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ChatHistoryTurn(BaseModel):
    """Conversation turn used to contextualize a question."""

    role: str | None = None
    content: str | None = None
    question: str | None = None


class AskRequest(BaseModel):
    """Question and optional context for a CyberRAG query."""

    question: str
    conversation_history: list[ChatHistoryTurn] | None = None
    source_type_filter: list[str] | None = None

    @field_validator("question")
    @classmethod
    def validate_question(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("La question doit être une chaîne non vide.")
        return value


class AskResponse(BaseModel):
    """Structured result returned by the RAG service."""

    model_config = ConfigDict(from_attributes=True)

    answer: str
    sources: list[dict[str, Any]]
    citation_warnings: list[str]
    timings_ms: dict[str, float] = Field(default_factory=dict)
    # retrieved_contexts: list[str] = Field(default_factory=list)
    is_success: bool = True
    error_message: str | None = None
