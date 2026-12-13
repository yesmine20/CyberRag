"""Embed validated chunks and save a cosine-similarity FAISS index."""

import json
from pathlib import Path

from src.config import settings

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CHUNK_PATH = ROOT / "data" / "knowledge_base" / "chunks.jsonl"
INDEX_DIR = settings.artifacts_dir / "cti_faiss"
INDEX_PATH = INDEX_DIR / "index.faiss"
METADATA_PATH = INDEX_DIR / "metadata.jsonl"
MANIFEST_PATH = INDEX_DIR / "manifest.json"
BATCH_SIZE = 16

METADATA_FIELDS = (
    "chunk_id",
    "document_id",
    "title",
    "source_url",
    "source_type",
    "section",
    "data_category",
    "cve_id",
    "vendor",
    "product",
    "component",
    "affected_versions",
    "remediation_scope",
    "scope_label",
    "cwe_id",
    "cwe_attribution",
    "fixed_version",
    "attack_id",
    "chunk_index",
    "text",
)


def load_chunks(path):
    if not path.exists():
        raise FileNotFoundError(
            f"Chunks absents : {path}. Lancez scripts.build_chunks d'abord."
        )

    chunks = []
    seen_ids = set()
    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                chunk = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON invalide dans chunks.jsonl, ligne {line_number}: {exc}") from exc

            chunk_id = chunk.get("chunk_id")
            text = chunk.get("text")
            if not isinstance(chunk_id, str) or not chunk_id.strip():
                raise ValueError(f"Identifiant de chunk absent, ligne {line_number}")
            if chunk_id in seen_ids:
                raise ValueError(f"Identifiant de chunk dupliqué : {chunk_id}")
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"Texte vide pour {chunk_id}")

            seen_ids.add(chunk_id)
            chunks.append(chunk)

    if not chunks:
        raise ValueError(f"Aucun chunk exploitable dans {path}")
    return chunks


def metadata_record(vector_id, chunk):
    record = {key: chunk.get(key, "") for key in METADATA_FIELDS}
    record["vector_id"] = vector_id
    return record


def _load_faiss_module():
    """Import the native FAISS extension only when building an index."""
    try:
        import faiss
    except ImportError as exc:
        raise RuntimeError(
            "FAISS est nécessaire pour construire l'index vectoriel. "
            "Vérifiez l'installation de faiss-cpu et ses dépendances natives."
        ) from exc
    return faiss


def load_reusable_vectors(faiss_module=None):
    """Reuse old normalized vectors when the exact chunk text is unchanged."""
    faiss_module = faiss_module or _load_faiss_module()
    paths = (INDEX_PATH, METADATA_PATH, MANIFEST_PATH)
    existing = [path.is_file() for path in paths]
    if not any(existing):
        return {}
    if not all(existing):
        raise ValueError("Artefacts FAISS incomplets; réparez-les avant reconstruction.")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if (
        manifest.get("embedding_model") != settings.embedding_model
        or manifest.get("index_type") != "IndexFlatIP"
    ):
        return {}

    old_index = faiss_module.read_index(str(INDEX_PATH))
    if (
        old_index.metric_type != faiss_module.METRIC_INNER_PRODUCT
        or old_index.ntotal != manifest.get("vector_count")
        or old_index.d != manifest.get("dimension")
    ):
        raise ValueError("Index FAISS existant incompatible avec son manifeste.")

    rows = []
    with METADATA_PATH.open(encoding="utf-8") as metadata_file:
        for line_number, line in enumerate(metadata_file, start=1):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Métadonnées FAISS invalides, ligne {line_number}: {exc}"
                ) from exc
            if not isinstance(row, dict):
                raise ValueError(f"Métadonnées FAISS invalides, ligne {line_number}.")
            rows.append(row)
    if len(rows) != old_index.ntotal:
        raise ValueError("Le nombre de métadonnées FAISS ne correspond pas à l'index.")

    reusable = {}
    seen_vector_ids = set()
    for row in rows:
        vector_id = row.get("vector_id")
        text = row.get("text")
        if (
            not isinstance(vector_id, int)
            or isinstance(vector_id, bool)
            or vector_id < 0
            or vector_id >= old_index.ntotal
            or vector_id in seen_vector_ids
            or not isinstance(text, str)
            or not text.strip()
        ):
            raise ValueError("Métadonnée FAISS invalide pour la réutilisation des vecteurs.")
        seen_vector_ids.add(vector_id)
        reusable.setdefault(
            text,
            np.asarray(old_index.reconstruct(vector_id), dtype=np.float32).copy(),
        )
    if seen_vector_ids != set(range(old_index.ntotal)):
        raise ValueError("Les vector_id FAISS ne sont pas contigus.")
    return reusable


def embedding_texts_to_encode(chunks, reusable_vectors):
    """Return unique new/changed chunk texts in stable corpus order."""
    return list(dict.fromkeys(
        chunk["text"] for chunk in chunks if chunk["text"] not in reusable_vectors
    ))


def build_index():
    faiss_module = _load_faiss_module()
    chunks = load_chunks(CHUNK_PATH)
    reusable_vectors = load_reusable_vectors(faiss_module)
    texts_to_encode = embedding_texts_to_encode(chunks, reusable_vectors)

    print(f"Modèle d'embedding : {settings.embedding_model}")
    print(f"Chunks à vectoriser : {len(chunks)}")
    print(f"Vecteurs réutilisables : {len(chunks) - len(texts_to_encode)}")
    print(f"Nouveaux textes à vectoriser : {len(texts_to_encode)}")
    encoded_by_text = {}
    if texts_to_encode:
        from sentence_transformers import SentenceTransformer

        model = SentenceTransformer(settings.embedding_model)
        encoded = model.encode(
            texts_to_encode,
            batch_size=BATCH_SIZE,
            show_progress_bar=True,
            convert_to_numpy=True,
            normalize_embeddings=True,
        )
        encoded = np.ascontiguousarray(encoded, dtype=np.float32)
        if encoded.ndim != 2 or encoded.shape[0] != len(texts_to_encode):
            raise ValueError(
                f"Sortie d'embedding inattendue : shape={encoded.shape}, "
                f"textes={len(texts_to_encode)}"
            )
        encoded_by_text = dict(zip(texts_to_encode, encoded, strict=True))

    vectors = np.ascontiguousarray(
        np.stack([
            reusable_vectors.get(chunk["text"], encoded_by_text.get(chunk["text"]))
            for chunk in chunks
        ]),
        dtype=np.float32,
    )

    if vectors.ndim != 2 or vectors.shape[0] != len(chunks):
        raise ValueError(
            f"Sortie d'embedding inattendue : shape={vectors.shape}, "
            f"chunks={len(chunks)}"
        )
    if not np.isfinite(vectors).all():
        raise ValueError("Les embeddings contiennent des valeurs NaN ou infinies")
    norms = np.linalg.norm(vectors, axis=1)
    if not np.allclose(norms, 1.0, atol=1e-3):
        raise ValueError("Les embeddings ne sont pas normalisés; index cosine non sûr")

    dimensions = int(vectors.shape[1])
    index = faiss_module.IndexFlatIP(dimensions)
    index.add(vectors)
    if index.ntotal != len(chunks):
        raise ValueError(
            f"Index incomplet : {index.ntotal} vecteurs pour {len(chunks)} chunks"
        )

    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    faiss_module.write_index(index, str(INDEX_PATH))
    with METADATA_PATH.open("w", encoding="utf-8", newline="\n") as metadata_file:
        for vector_id, chunk in enumerate(chunks):
            metadata_file.write(
                json.dumps(metadata_record(vector_id, chunk), ensure_ascii=False) + "\n"
            )

    manifest = {
        "embedding_model": settings.embedding_model,
        "index_type": "IndexFlatIP",
        "similarity": "cosine (vecteurs normalisés)",
        "dimension": dimensions,
        "vector_count": int(index.ntotal),
        "metadata_file": METADATA_PATH.name,
        "batch_size": BATCH_SIZE,
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Index FAISS écrit : {INDEX_PATH}")
    print(f"Métadonnées alignées écrites : {METADATA_PATH}")
    print(f"Vecteurs : {index.ntotal} | Dimensions : {dimensions}")


if __name__ == "__main__":
    build_index()
