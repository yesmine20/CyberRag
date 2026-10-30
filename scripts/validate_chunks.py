"""Validate generated RAG chunks and their links to source units."""

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from transformers import AutoTokenizer

from src.config import settings

ROOT = Path(__file__).resolve().parents[1]
UNIT_PATH = ROOT / "data" / "knowledge_base" / "units.jsonl"
CHUNK_PATH = ROOT / "data" / "knowledge_base" / "chunks.jsonl"
MAX_TOKENS = 350

REQUIRED_FIELDS = (
    "chunk_id",
    "document_id",
    "source_type",
    "source_url",
    "chunk_index",
    "chunk_tokens",
    "text",
)


def read_jsonl(path, label, errors):
    records = []
    if not path.exists():
        errors.append(f"Fichier {label} introuvable : {path}")
        return records

    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                errors.append(f"{label}, ligne {line_number}: ligne vide")
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"{label}, ligne {line_number}: JSON invalide ({exc})")
                continue
            if not isinstance(record, dict):
                errors.append(f"{label}, ligne {line_number}: objet JSON attendu")
                continue
            records.append(record)
    return records


def validate():
    errors = []
    warnings = []
    units = read_jsonl(UNIT_PATH, "unités", errors)
    chunks = read_jsonl(CHUNK_PATH, "chunks", errors)
    if errors and not units and not chunks:
        for error in errors:
            print(f"[ERREUR] {error}")
        return False

    unit_documents = {
        unit.get("document_id")
        for unit in units
        if isinstance(unit.get("document_id"), str)
    }
    tokenizer = AutoTokenizer.from_pretrained(
        settings.embedding_model, local_files_only=True
    )

    ids = Counter()
    by_document = defaultdict(list)
    by_source = Counter()
    token_lengths = []
    exact_texts = defaultdict(list)

    for position, chunk in enumerate(chunks, start=1):
        chunk_id = chunk.get("chunk_id", f"ligne {position}")
        for field in REQUIRED_FIELDS:
            value = chunk.get(field)
            if field == "chunk_index":
                if not isinstance(value, int) or value < 1:
                    errors.append(f"{chunk_id}: chunk_index doit être un entier positif")
            elif field == "chunk_tokens":
                if not isinstance(value, int) or value < 1:
                    errors.append(f"{chunk_id}: chunk_tokens doit être un entier positif")
            elif not isinstance(value, str) or not value.strip():
                errors.append(f"{chunk_id}: champ '{field}' absent ou vide")

        if not isinstance(chunk.get("text"), str) or not chunk["text"].strip():
            continue

        ids[chunk_id] += 1
        document_id = chunk.get("document_id")
        if document_id not in unit_documents:
            errors.append(f"{chunk_id}: aucun document correspondant dans units.jsonl")
        by_document[document_id].append(chunk)
        by_source[chunk.get("source_type", "unknown")] += 1

        actual_tokens = len(tokenizer.tokenize(chunk["text"], verbose=False))
        token_lengths.append(actual_tokens)
        if chunk.get("chunk_tokens") != actual_tokens:
            errors.append(
                f"{chunk_id}: chunk_tokens={chunk.get('chunk_tokens')}, "
                f"mais le tokenizer en compte {actual_tokens}"
            )
        if actual_tokens > MAX_TOKENS:
            errors.append(
                f"{chunk_id}: {actual_tokens} tokens, limite={MAX_TOKENS}"
            )

        normalized_text = " ".join(chunk["text"].split()).casefold()
        exact_texts[normalized_text].append(chunk_id)

    for chunk_id, count in ids.items():
        if count > 1:
            errors.append(f"Identifiant de chunk dupliqué : {chunk_id} ({count} occurrences)")

    for document_id, document_chunks in by_document.items():
        indexes = sorted(chunk.get("chunk_index") for chunk in document_chunks)
        expected = list(range(1, len(indexes) + 1))
        if indexes != expected:
            errors.append(f"{document_id}: indices de chunks manquants ou répétés")

        source_types = {chunk.get("source_type") for chunk in document_chunks}
        if len(source_types) > 1:
            errors.append(f"{document_id}: source_type incohérent entre ses chunks")

    duplicate_groups = sorted(
        (chunk_ids for chunk_ids in exact_texts.values() if len(chunk_ids) > 1),
        key=len,
        reverse=True,
    )
    if duplicate_groups:
        duplicate_occurrences = sum(len(chunk_ids) - 1 for chunk_ids in duplicate_groups)
        warnings.append(
            f"{duplicate_occurrences} chunks ont un texte identique à un autre, "
            f"dans {len(duplicate_groups)} groupes (comparaison du texte seul; "
            "les métadonnées ne sont pas prises en compte)"
        )
        for chunk_ids in duplicate_groups[:10]:
            warnings.append(
                f"Exemple de répétition ({len(chunk_ids)} chunks) : "
                + ", ".join(chunk_ids[:3])
            )
        if len(duplicate_groups) > 10:
            warnings.append(
                f"{len(duplicate_groups) - 10} autres groupes de texte répété non affichés"
            )

    print("\n=== VALIDATION DES CHUNKS RAG ===")
    print(f"Unités lues : {len(units)}")
    print(f"Chunks lus : {len(chunks)}")
    print(f"Chunks par source : {dict(by_source)}")
    if token_lengths:
        print(
            "Tokens recalculés : "
            f"min={min(token_lengths)}, médiane={median(token_lengths):.0f}, "
            f"max={max(token_lengths)}"
        )
    print(f"Erreurs : {len(errors)}")
    for error in errors:
        print(f"  [ERREUR] {error}")
    print(f"Avertissements : {len(warnings)}")
    for warning in warnings:
        print(f"  [ATTENTION] {warning}")

    if errors:
        print("RÉSULTAT : ÉCHEC — corriger les erreurs avant l'indexation.")
        return False
    if warnings:
        print("RÉSULTAT : À EXAMINER — vérifier les chunks signalés.")
    else:
        print("RÉSULTAT : VALIDATION TECHNIQUE RÉUSSIE.")
    return True


if __name__ == "__main__":
    sys.exit(0 if validate() else 1)
