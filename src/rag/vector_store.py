"""Load and validate the project's native FAISS index and metadata sidecar."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.config import settings

from langchain_core.documents import Document


INDEX_DIR = settings.artifacts_dir / "cti_faiss"
INDEX_PATH = INDEX_DIR / "index.faiss"
METADATA_PATH = INDEX_DIR / "metadata.jsonl"
MANIFEST_PATH = INDEX_DIR / "manifest.json"


def _load_faiss_module() -> Any:
    """Import FAISS only when the native index is actually opened."""
    try:
        import faiss
    except ImportError as exc:
        raise RuntimeError(
            "FAISS est nécessaire pour charger l'index vectoriel. "
            "Vérifiez l'installation de faiss-cpu et ses dépendances natives."
        ) from exc
    return faiss


@dataclass(frozen=True)
class LoadedFaissIndex:
    """Validated FAISS index with its vector-ID-to-Document mapping."""

    index: Any
    documents_by_vector_id: dict[int, Document]


def _read_manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Impossible de lire le manifeste FAISS {path}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError(f"Manifeste FAISS invalide : un objet JSON est attendu ({path})")
    return manifest


def _read_documents(path: Path) -> dict[int, Document]:
    documents: dict[int, Document] = {}
    seen_chunk_ids: set[str] = set()

    try:
        file = path.open(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Impossible de lire les métadonnées FAISS {path}: {exc}") from exc

    with file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON invalide dans {path.name}, ligne {line_number}: {exc}") from exc

            if not isinstance(row, dict):
                raise ValueError(f"Métadonnée invalide à la ligne {line_number}: objet attendu")
            vector_id = row.get("vector_id")
            chunk_id = row.get("chunk_id")
            text = row.get("text")
            if not isinstance(vector_id, int) or isinstance(vector_id, bool) or vector_id < 0:
                raise ValueError(f"vector_id invalide à la ligne {line_number}")
            if vector_id in documents:
                raise ValueError(f"vector_id dupliqué dans les métadonnées : {vector_id}")
            if not isinstance(chunk_id, str) or not chunk_id.strip():
                raise ValueError(f"chunk_id absent à la ligne {line_number}")
            if chunk_id in seen_chunk_ids:
                raise ValueError(f"chunk_id dupliqué dans les métadonnées : {chunk_id}")
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"Texte vide pour le chunk {chunk_id}")

            metadata = {key: value for key, value in row.items() if key != "text"}
            documents[vector_id] = Document(
                id=chunk_id,
                page_content=text,
                metadata=metadata,
            )
            seen_chunk_ids.add(chunk_id)

    return documents


def load_faiss_index() -> LoadedFaissIndex:
    """Load native artifacts, refusing model, metric, or mapping mismatches."""
    for path in (INDEX_PATH, METADATA_PATH, MANIFEST_PATH):
        if not path.is_file():
            raise FileNotFoundError(f"Artefact FAISS manquant : {path}")

    manifest = _read_manifest(MANIFEST_PATH)
    if manifest.get("embedding_model") != settings.embedding_model:
        raise ValueError(
            "Le modèle configuré ne correspond pas à celui de l'index : "
            f"config={settings.embedding_model!r}, "
            f"index={manifest.get('embedding_model')!r}. Reconstruisez l'index "
            "ou utilisez le modèle qui a servi à l'indexation."
        )
    if manifest.get("index_type") != "IndexFlatIP":
        raise ValueError(f"Type d'index non pris en charge : {manifest.get('index_type')!r}")

    faiss_module = _load_faiss_module()
    index = faiss_module.read_index(str(INDEX_PATH))
    if index.metric_type != faiss_module.METRIC_INNER_PRODUCT:
        raise ValueError("L'index FAISS doit utiliser le produit scalaire (IndexFlatIP)")
    if index.d != manifest.get("dimension"):
        raise ValueError(
            f"Dimension FAISS incohérente : index={index.d}, "
            f"manifeste={manifest.get('dimension')}"
        )
    if index.ntotal != manifest.get("vector_count"):
        raise ValueError(
            f"Nombre de vecteurs incohérent : index={index.ntotal}, "
            f"manifeste={manifest.get('vector_count')}"
        )

    documents = _read_documents(METADATA_PATH)
    if len(documents) != index.ntotal:
        raise ValueError(
            f"Nombre de métadonnées incohérent : {len(documents)} lignes pour "
            f"{index.ntotal} vecteurs"
        )
    expected_ids = set(range(index.ntotal))
    actual_ids = set(documents)
    if actual_ids != expected_ids:
        missing = sorted(expected_ids - actual_ids)[:5]
        unexpected = sorted(actual_ids - expected_ids)[:5]
        raise ValueError(
            "Les vector_id ne correspondent pas aux positions FAISS "
            f"(manquants={missing}, inattendus={unexpected})"
        )

    return LoadedFaissIndex(index=index, documents_by_vector_id=documents)
