"""Tests for configurable Hugging Face offline mode."""

import logging
import os

import pytest

from src.config import _configure_hf_offline_mode


def test_hf_offline_defaults_to_true_and_synchronizes_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HF_HUB_OFFLINE", raising=False)
    monkeypatch.delenv("TRANSFORMERS_OFFLINE", raising=False)

    assert _configure_hf_offline_mode() is True
    assert os.environ["HF_HUB_OFFLINE"] == "1"
    assert os.environ["TRANSFORMERS_OFFLINE"] == "1"


def test_hf_offline_uses_legacy_setting_when_canonical_value_is_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HF_HUB_OFFLINE", raising=False)
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "false")

    assert _configure_hf_offline_mode() is False
    assert os.environ["HF_HUB_OFFLINE"] == "0"
    assert os.environ["TRANSFORMERS_OFFLINE"] == "0"


@pytest.mark.parametrize(
    ("raw_value", "expected", "normalized"),
    [
        ("true", True, "1"),
        ("1", True, "1"),
        ("false", False, "0"),
        ("0", False, "0"),
    ],
)
def test_hf_offline_accepts_boolean_text_and_synchronizes_variables(
    monkeypatch: pytest.MonkeyPatch,
    raw_value: str,
    expected: bool,
    normalized: str,
) -> None:
    monkeypatch.setenv("HF_HUB_OFFLINE", raw_value)
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "true" if not expected else "false")

    assert _configure_hf_offline_mode() is expected
    assert os.environ["HF_HUB_OFFLINE"] == normalized
    assert os.environ["TRANSFORMERS_OFFLINE"] == normalized


def test_hf_offline_invalid_value_warns_and_falls_back_to_offline(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("HF_HUB_OFFLINE", "sometimes")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "false")

    with caplog.at_level(logging.WARNING, logger="src.config"):
        assert _configure_hf_offline_mode() is True

    assert "Configuration invalide pour HF_HUB_OFFLINE" in caplog.text
    assert os.environ["HF_HUB_OFFLINE"] == "1"
    assert os.environ["TRANSFORMERS_OFFLINE"] == "1"
