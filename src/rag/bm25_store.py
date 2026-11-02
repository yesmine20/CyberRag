"""Build and load the local lexical BM25 index aligned with chunks.jsonl."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from src.config import settings


ROOT = Path(__file__).resolve().parents[2]
CHUNK_PATH = ROOT / "data" / "knowledge_base" / "chunks.jsonl"
INDEX_DIR = settings.artifacts_dir / "cti_bm25"
METADATA_PATH = INDEX_DIR / "metadata.jsonl"
MANIFEST_PATH = INDEX_DIR / "manifest.json"
TOKENIZER_PATTERN = r"(?i)cve-\d{4}-\d+|t\d{4}(?:\.\d{3})?|[a-z0-9]+(?:[._/-][a-z0-9]+)*"


def _tokenizer() -> Any:
    # Keep identifiers such as CVE-2021-44228 and T1110.003 as single terms.
    from bm25s.tokenization import Tokenizer

    return Tokenizer(stemmer=None, stopwords=[], splitter=TOKENIZER_PATTERN)


def _load_chunks() -> list[dict[str, Any]]:
    if not CHUNK_PATH.is_file():
        raise FileNotFoundError(f"Chunks absents : {CHUNK_PATH}. Lancez scripts.build_chunks.")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    with CHUNK_PATH.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON invalide dans chunks.jsonl, ligne {line_number}") from exc
            chunk_id, text = row.get("chunk_id"), row.get("text")
            if not isinstance(chunk_id, str) or not chunk_id.strip() or chunk_id in seen:
                raise ValueError(f"chunk_id absent ou dupliqué, ligne {line_number}")
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"Texte vide pour {chunk_id}")
            seen.add(chunk_id)
            rows.append(row)
    if not rows:
        raise ValueError(f"Aucun chunk exploitable dans {CHUNK_PATH}")
    return rows


def chunks_sha256() -> str:
    digest = hashlib.sha256()
    with CHUNK_PATH.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_bm25_index() -> None:
    import bm25s

    rows = _load_chunks()
    texts = [row["text"] for row in rows]
    tokenizer = _tokenizer()
    tokenized = tokenizer.tokenize(texts)

    # Lucene BM25 defaults: k1=1.2, b=0.75. Keep explicit for reproducibility.
    index = bm25s.BM25(method="lucene", k1=1.2, b=0.75)
    index.index(tokenized)

    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    index.save(str(INDEX_DIR))
    tokenizer.save_vocab(save_dir=str(INDEX_DIR))
    tokenizer.save_stopwords(save_dir=str(INDEX_DIR))
    with METADATA_PATH.open("w", encoding="utf-8", newline="\n") as output:
        for row in rows:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")
    manifest = {
        "index_type": "BM25S",
        "bm25_method": "lucene",
        "k1": 1.2,
        "b": 0.75,
        "document_count": len(rows),
        "chunk_sha256": chunks_sha256(),
        "tokenizer_pattern": TOKENIZER_PATTERN,
        "metadata_file": METADATA_PATH.name,
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Index BM25S écrit : {INDEX_DIR}")
    print(f"Chunks indexés : {len(rows)} | Modèle : Lucene BM25 | k1=1.2 | b=0.75")


def load_bm25_index() -> tuple[Any, Any, list[dict[str, Any]]]:
    import bm25s

    for path in (INDEX_DIR, METADATA_PATH, MANIFEST_PATH):
        if not path.exists():
            raise FileNotFoundError(
                f"Index BM25 manquant : {path}. Lancez python -m scripts.build_bm25_index."
            )
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Manifeste BM25 invalide : {exc}") from exc
    if manifest.get("index_type") != "BM25S":
        raise ValueError("Type d'index BM25 inattendu")
    if manifest.get("tokenizer_pattern") != TOKENIZER_PATTERN:
        raise ValueError("Le tokenizer BM25 ne correspond pas au manifeste; reconstruisez l'index")
    if manifest.get("chunk_sha256") != chunks_sha256():
        raise ValueError("chunks.jsonl a changé depuis la construction BM25; reconstruisez l'index")

    rows = [
        json.loads(line)
        for line in METADATA_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if len(rows) != manifest.get("document_count"):
        raise ValueError("Nombre de lignes des métadonnées BM25 incohérent")
    if [row.get("chunk_id") for row in rows] != [row.get("chunk_id") for row in _load_chunks()]:
        raise ValueError("Ordre des chunks BM25 différent de chunks.jsonl; reconstruisez l'index")

    tokenizer = _tokenizer()
    tokenizer.load_vocab(str(INDEX_DIR))
    tokenizer.load_stopwords(str(INDEX_DIR))
    index = bm25s.BM25.load(str(INDEX_DIR), mmap=True)
    return index, tokenizer, rows
