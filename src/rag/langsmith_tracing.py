"""Opt-in LangSmith tracing with CTI payloads hidden before upload."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Any, TypeVar

from src.config import settings

T = TypeVar("T")
logger = logging.getLogger(__name__)
_TRACE_STATUS_KEY = "cyberrag_status"
_TRACE_ERROR_CATEGORY_KEY = "cyberrag_error_category"
_TRACE_ERROR_CATEGORIES = {
    "authentication",
    "rate_limit",
    "model_unavailable",
    "timeout",
    "dependency_unavailable",
    "processing_error",
}


def _redact_trace_error(payload: dict[str, Any]) -> dict[str, Any]:
    """Avoid uploading exception text, which may echo a query or source text."""
    if "error" in payload:
        return {"error": "[masqué]"}
    return payload


def _redact_trace_metadata(payload: dict[str, Any]) -> dict[str, Any]:
    """Allow only the small, non-sensitive CyberRAG outcome metadata set."""
    status = payload.get(_TRACE_STATUS_KEY)
    category = payload.get(_TRACE_ERROR_CATEGORY_KEY)
    safe: dict[str, str] = {}
    if isinstance(status, str) and status in {"success", "failure"}:
        safe[_TRACE_STATUS_KEY] = status
    if isinstance(category, str) and category in _TRACE_ERROR_CATEGORIES:
        safe[_TRACE_ERROR_CATEGORY_KEY] = category
    return safe


def error_category(error: BaseException | str) -> str:
    """Map an error to a safe category without returning its message."""
    text = error if isinstance(error, str) else str(error)
    lowered = text.lower()
    if any(token in lowered for token in ("invalid_api_key", "401", "authentication", "missing-key")):
        return "authentication"
    if "rate_limit_exceeded" in lowered or "429" in lowered or "rate limit" in lowered:
        return "rate_limit"
    if "model_not_found" in lowered or "decommissioned" in lowered or "model unavailable" in lowered:
        return "model_unavailable"
    if isinstance(error, TimeoutError) or "timeout" in lowered or "timed out" in lowered:
        return "timeout"
    if isinstance(error, ConnectionError) or any(
        token in lowered for token in ("unavailable", "connection", "network")
    ):
        return "dependency_unavailable"
    return "processing_error"


def _log_trace_failure(stage: str, error: BaseException) -> None:
    """Log tracing failures locally without logging potentially sensitive text."""
    logger.warning(
        "Erreur LangSmith pour l'étape %s (%s) ; le traitement RAG continue.",
        stage,
        type(error).__name__,
    )


def _set_trace_outcome(status: str, category: str | None = None) -> None:
    """Attach only approved outcome fields to the current LangSmith run."""
    from langsmith.run_helpers import set_run_metadata

    metadata = {_TRACE_STATUS_KEY: status}
    if category:
        metadata[_TRACE_ERROR_CATEGORY_KEY] = category
    set_run_metadata(**metadata)


@lru_cache(maxsize=1)
def _get_client() -> Any:
    """Create the client only when tracing is enabled and fully configured."""
    if not settings.langsmith_tracing:
        raise RuntimeError("Le tracing LangSmith n'est pas activé.")
    if not settings.langsmith_api_key.strip():
        raise RuntimeError(
            "LANGSMITH_TRACING=true nécessite une valeur LANGSMITH_API_KEY."
        )

    from langsmith import Client

    # Redact every span's inputs and outputs client-side before transmission.
    return Client(
        api_url=settings.langsmith_endpoint,
        api_key=settings.langsmith_api_key,
        hide_inputs=True,
        hide_outputs=True,
        hide_metadata=_redact_trace_metadata,
        anonymizer=_redact_trace_error,
    )


def trace_stage(
    name: str,
    operation: Callable[[], T],
    *,
    run_type: str = "chain",
    result_metadata: Callable[[T], Mapping[str, str]] | None = None,
) -> T:
    """Trace a stage without sending its arguments or return value to LangSmith.

    The operation's actual result is returned unchanged to CyberRAG. When
    tracing is disabled, the LangSmith SDK is not imported and no network call
    is made.
    """
    if not settings.langsmith_tracing:
        return operation()

    try:
        from langsmith import traceable

        client = _get_client()
        state: dict[str, Any] = {"started": False, "completed": False}

        def traced_operation() -> T:
            state["started"] = True
            try:
                result = operation()
            except Exception as operation_error:
                state["operation_error"] = operation_error
                category = error_category(operation_error)
                try:
                    _set_trace_outcome("failure", category)
                except Exception as tracing_error:
                    _log_trace_failure(name, tracing_error)
                # Let LangSmith mark the span as failed, without exposing the
                # original exception text. The original exception is re-raised
                # locally after the tracing wrapper returns.
                raise RuntimeError("CyberRAG stage failed") from None

            state["result"] = result
            state["completed"] = True
            try:
                if result_metadata is None:
                    _set_trace_outcome("success")
                else:
                    safe_metadata = _redact_trace_metadata(dict(result_metadata(result)))
                    _set_trace_outcome(
                        safe_metadata.get(_TRACE_STATUS_KEY, "success"),
                        safe_metadata.get(_TRACE_ERROR_CATEGORY_KEY),
                    )
            except Exception as tracing_error:
                _log_trace_failure(name, tracing_error)
            return result

        wrapped_operation = traceable(
            name=name,
            run_type=run_type,
            project_name=settings.langsmith_project,
            client=client,
            enabled=True,
            process_inputs=lambda _inputs: {"payload": "[masqué]"},
            process_outputs=lambda _outputs: {"payload": "[masqué]"},
        )(traced_operation)
    except Exception as tracing_error:
        _log_trace_failure(name, tracing_error)
        return operation()

    try:
        result = wrapped_operation()
    except Exception as tracing_or_operation_error:
        if "operation_error" in state:
            raise state["operation_error"]
        if state["completed"]:
            _log_trace_failure(name, tracing_or_operation_error)
            return state["result"]
        # The stage was never entered, so it is safe to run it once without
        # telemetry. Never retry after the operation has started.
        _log_trace_failure(name, tracing_or_operation_error)
        if state["started"]:
            raise
        return operation()
    return result


def flush_traces() -> None:
    """Wait for queued trace uploads before a CLI process exits."""
    if settings.langsmith_tracing:
        try:
            _get_client().flush()
        except Exception as exc:
            # Telemetry must not turn a successful RAG response into a failure.
            logger.warning(
                "Impossible de terminer l'envoi des traces LangSmith (%s).",
                type(exc).__name__,
            )
