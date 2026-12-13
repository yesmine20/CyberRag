"""Pytest configuration and environment initialization."""

import os

# Ensure OpenMP, HuggingFace, and Transformers flags are active before test collection
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import src.config  # noqa: F401
