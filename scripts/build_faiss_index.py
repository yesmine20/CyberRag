"""Embed validated chunks and save a cosine-similarity FAISS index."""

import json
from pathlib import Path

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

from src.config import settings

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


def build_index():
    chunks = load_chunks(CHUNK_PATH)
    texts = [chunk["text"] for chunk in chunks]

    print(f"Modèle d'embedding : {settings.embedding_model}")
    print(f"Chunks à vectoriser : {len(chunks)}")
    model = SentenceTransformer(settings.embedding_model)
    vectors = model.encode(
        texts,
        batch_size=BATCH_SIZE,
        show_progress_bar=True,
        convert_to_numpy=True,
        normalize_embeddings=True,
    )
    vectors = np.ascontiguousarray(vectors, dtype=np.float32)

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
    index = faiss.IndexFlatIP(dimensions)
    index.add(vectors)
    if index.ntotal != len(chunks):
        raise ValueError(
            f"Index incomplet : {index.ntotal} vecteurs pour {len(chunks)} chunks"
        )

    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(INDEX_PATH))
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
