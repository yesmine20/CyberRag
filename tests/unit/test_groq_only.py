"""Groq-only runtime and evaluation-candidate generation tests."""

import json
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda

import scripts.ask_rag as ask_rag
import scripts.generate_eval_candidates as candidate_script
import src.rag.generation as generation
from scripts.generate_eval_candidates import generate_qa, to_candidate
from src.rag.generation import CyberRAGChain


def _make_chain(monkeypatch: pytest.MonkeyPatch, *, api_key: str, model: str | None = None):
    chat_groq = MagicMock(return_value=RunnableLambda(lambda _: AIMessage(content="ok")))
    monkeypatch.setitem(sys.modules, "langchain_groq", SimpleNamespace(ChatGroq=chat_groq))
    monkeypatch.setattr(
        generation,
        "settings",
        SimpleNamespace(groq_model="openai/gpt-oss-20b", groq_api_key=api_key),
    )
    chain = CyberRAGChain(
        retriever=SimpleNamespace(initialization_timings_ms={}),
        llm_model=model,
    )
    return chain, chat_groq


def test_chain_uses_configured_groq_model(monkeypatch: pytest.MonkeyPatch) -> None:
    _, chat_groq = _make_chain(monkeypatch, api_key="test-key")

    chat_groq.assert_called_once_with(
        model="openai/gpt-oss-20b",
        temperature=0,
        api_key="test-key",
        max_retries=2,
        request_timeout=60.0,
    )


def test_chain_preserves_explicit_model_override(monkeypatch: pytest.MonkeyPatch) -> None:
    _, chat_groq = _make_chain(
        monkeypatch, api_key="test-key", model="org/temporary-model"
    )

    assert chat_groq.call_args.kwargs["model"] == "org/temporary-model"


def test_chain_uses_placeholder_when_groq_key_is_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, chat_groq = _make_chain(monkeypatch, api_key="")

    assert chat_groq.call_args.kwargs["api_key"] == "missing-key"


def test_chain_no_longer_accepts_provider_selection() -> None:
    with pytest.raises(TypeError, match="llm_provider"):
        CyberRAGChain(llm_provider="local")  # type: ignore[call-arg]


def test_ask_rag_cli_help_has_no_provider_or_keep_alive_options(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["ask_rag", "--help"])

    with pytest.raises(SystemExit) as exc_info:
        ask_rag.main()

    assert exc_info.value.code == 0
    help_text = capsys.readouterr().out
    assert "--provider" not in help_text
    assert "--keep-alive" not in help_text
    assert "--llm-model" in help_text


def test_candidate_generator_uses_mocked_groq_client() -> None:
    client = MagicMock()
    client.chat.completions.create.return_value = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content=json.dumps(
                        {
                            "is_usable": True,
                            "question": "Quelle mesure est recommandée ?",
                            "ground_truth": "Appliquer la mesure indiquée.",
                        }
                    )
                )
            )
        ]
    )

    result = generate_qa(client, "openai/gpt-oss-20b", "Extrait CTI de test.")

    assert result["is_usable"] is True
    client.chat.completions.create.assert_called_once()
    call = client.chat.completions.create.call_args.kwargs
    assert call["model"] == "openai/gpt-oss-20b"
    assert call["response_format"] == {"type": "json_object"}
    assert "Extrait CTI de test." in call["messages"][1]["content"]


def test_candidate_output_keeps_evaluation_record_contract() -> None:
    chunk = {
        "chunk_id": "chunk-1",
        "document_id": "doc-1",
        "source_type": "cisa_advisory",
    }
    qa = {
        "is_usable": True,
        "question": "Question d'évaluation ?",
        "ground_truth": "Réponse attendue.",
    }

    candidate = to_candidate(chunk, qa, "openai/gpt-oss-20b")

    assert candidate["query"] == qa["question"]
    assert candidate["ground_truth"] == qa["ground_truth"]
    assert candidate["expected_chunk_ids"] == ["chunk-1"]
    assert candidate["generation_model"] == "openai/gpt-oss-20b"
    assert candidate["review_status"] == "needs_human_review"


def test_candidate_generator_requires_key_before_client_creation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(candidate_script, "load_dotenv", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(
        sys,
        "argv",
        ["generate_eval_candidates", "--limit", "1"],
    )

    with pytest.raises(SystemExit) as exc_info:
        candidate_script.main()

    assert exc_info.value.code == 2
    assert "GROQ_API_KEY est requis" in capsys.readouterr().err


def test_candidate_generator_help_is_manual_and_groq_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["generate_eval_candidates", "--help"])

    with pytest.raises(SystemExit) as exc_info:
        candidate_script.main()

    assert exc_info.value.code == 0
    help_text = capsys.readouterr().out
    assert "Groq" in help_text
    assert "--base-url" not in help_text
