"""Process-wide runtime configuration for PyTorch-backed RAG models."""

from __future__ import annotations

import logging
from threading import Lock

from src.config import settings

logger = logging.getLogger(__name__)
_initialization_lock = Lock()
_initialized = False


def initialize_torch_runtime() -> None:
    """Apply configured PyTorch thread limits once in this process.

    PyTorch is imported only when a model factory first needs it, preserving
    the lazy model-loading behavior used by exact-CVE requests.
    """
    global _initialized

    if _initialized:
        return

    with _initialization_lock:
        if _initialized:
            return

        try:
            import torch

            # Inter-op settings are one-shot, so apply them before any model
            # constructor can start parallel work.
            torch.set_num_interop_threads(settings.torch_num_interop_threads)
            torch.set_num_threads(settings.torch_num_threads)
            interop_threads = torch.get_num_interop_threads()
            intraop_threads = torch.get_num_threads()
        except Exception as exc:
            raise RuntimeError(
                "Impossible d'initialiser le runtime PyTorch avec "
                f"TORCH_NUM_INTEROP_THREADS={settings.torch_num_interop_threads} "
                f"et TORCH_NUM_THREADS={settings.torch_num_threads}. "
                "Vérifiez que PyTorch n'a pas déjà démarré son travail parallèle."
            ) from exc

        _initialized = True
        logger.info(
            "Runtime PyTorch initialisé : intra-op=%s, inter-op=%s",
            intraop_threads,
            interop_threads,
        )
