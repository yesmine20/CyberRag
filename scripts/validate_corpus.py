
"""Validate the RAG knowledge corpus before embedding generation."""

import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = ROOT / "data" / "knowledge_base" / "sources.jsonl"

REQUIRED_FIELDS = [
    "document_id",
    "title",
    "source_url",
    "source_type",
    "retrieved",
    "version",
    "text",
]

MIN_TEXT_CHARS = 80
MAX_TEXT_CHARS = 30_000

# Indicators of common encoding corruption.
SUSPICIOUS_STRINGS = [
    "â€™",
    "â€œ",
    "â€",
    "ï»¿",
    "�",
    "Ã©",
    "Ã¨",
    "Ã ",
]

# Known examples of words accidentally joined during extraction.
KNOWN_JOINED_WORDS = [
    "organizationsdiscover",
    "credentialbased",
    "credentialstuffing",
]


def normalize(text):
    """Normalize text for duplicate detection."""
    return re.sub(r"\s+", " ", text).strip().casefold()


def validate():
    errors = []
    warnings = []
    records = []

    if not CORPUS_PATH.exists():
        print(f"ERROR: Corpus introuvable : {CORPUS_PATH}")
        return False

    # 1. JSONL validity
    with CORPUS_PATH.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                warnings.append(f"Ligne {line_number} vide")
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(
                    f"Ligne {line_number}: JSON invalide ({exc})"
                )
                continue

            if not isinstance(record, dict):
                errors.append(
                    f"Ligne {line_number}: un objet JSON était attendu"
                )
                continue

            record["_line"] = line_number
            records.append(record)

    # 2. Required metadata and field types
    for record in records:
        line = record["_line"]
        doc_id = record.get("document_id", f"ligne {line}")

        for field in REQUIRED_FIELDS:
            value = record.get(field)

            if not isinstance(value, str) or not value.strip():
                errors.append(
                    f"{doc_id}: champ '{field}' absent ou invalide"
                )

        url = record.get("source_url")
        if isinstance(url, str) and url.strip():
            if not url.startswith(("https://", "http://")):
                warnings.append(
                    f"{doc_id}: URL inhabituelle : {url}"
                )

    # 3. Duplicate IDs and exact duplicate content
    ids = Counter(
        r["document_id"]
        for r in records
        if isinstance(r.get("document_id"), str)
        and r["document_id"].strip()
    )

    for doc_id, count in ids.items():
        if count > 1:
            errors.append(
                f"Identifiant dupliqué : {doc_id} ({count} occurrences)"
            )

    content_ids = {}
    for record in records:
        text = record.get("text")
        if not isinstance(text, str) or not text.strip():
            continue

        normalized = normalize(text)
        if normalized in content_ids:
            warnings.append(
                f"Contenu dupliqué : {record.get('document_id')} "
                f"et {content_ids[normalized]}"
            )
        else:
            content_ids[normalized] = record.get("document_id")

    # 4. Text quality and extraction anomalies
    lengths = []
    source_counts = Counter()
    suspicious_count = 0

    for record in records:
        doc_id = record.get("document_id", f"ligne {record['_line']}")
        text = record.get("text")

        if not isinstance(text, str) or not text.strip():
            errors.append(f"{doc_id}: texte vide")
            continue

        char_count = len(text)
        word_count = len(text.split())
        lengths.append(char_count)

        if char_count < MIN_TEXT_CHARS:
            warnings.append(
                f"{doc_id}: texte très court ({char_count} caractères)"
            )

        if char_count > MAX_TEXT_CHARS:
            warnings.append(
                f"{doc_id}: texte très long ({char_count} caractères)"
            )

        for pattern in SUSPICIOUS_STRINGS:
            count = text.count(pattern)
            if count:
                suspicious_count += count
                warnings.append(
                    f"{doc_id}: caractère/encodage suspect "
                    f"{pattern!r} ({count} occurrence(s))"
                )

        if unicodedata.normalize("NFC", text) != text:
            warnings.append(f"{doc_id}: texte non normalisé en Unicode NFC")

        invisible = [
            char for char in text
            if unicodedata.category(char) == "Cf"
        ]
        if invisible:
            warnings.append(
                f"{doc_id}: caractères de format invisibles ({len(invisible)})"
            )

        if re.search(r"</?[A-Za-z][^>]*>", text):
            warnings.append(f"{doc_id}: balise HTML résiduelle détectée")

        for word in KNOWN_JOINED_WORDS:
            if word.casefold() in text.casefold():
                warnings.append(
                    f"{doc_id}: mot potentiellement collé : {word}"
                )

        # Control characters, excluding normal whitespace.
        controls = [
            char for char in text
            if ord(char) < 32 and char not in "\n\r\t"
        ]
        if controls:
            warnings.append(
                f"{doc_id}: caractères de contrôle détectés"
            )

        if "\x00" in text:
            errors.append(f"{doc_id}: caractère NUL détecté")

        # Suspicious excessive whitespace.
        if re.search(r" {5,}", text):
            warnings.append(
                f"{doc_id}: séquence de 5 espaces ou plus"
            )

        # Repeated page headers/footers may indicate PDF extraction noise.
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        repeated_lines = Counter(lines)
        for line, count in repeated_lines.items():
            if count >= 4 and len(line) < 100:
                warnings.append(
                    f"{doc_id}: ligne répétée {count} fois : "
                    f"{line[:70]!r}"
                )

        source_type = record.get("source_type")
        if isinstance(source_type, str) and source_type.strip():
            source_counts[source_type] += 1

    # 5. Report
    print("\n=== VALIDATION DU CORPUS RAG ===")
    print(f"Fichier : {CORPUS_PATH}")
    print(f"Records JSON valides : {len(records)}")
    print(f"Identifiants uniques : {len(ids)}")
    print(f"Sources : {dict(source_counts)}")

    if lengths:
        word_counts = [
            len(r["text"].split())
            for r in records
            if isinstance(r.get("text"), str) and r["text"].strip()
        ]

        print("\n=== LONGUEUR DES DOCUMENTS ===")
        print(f"Caractères : min={min(lengths)}, "
              f"médiane={median(lengths):.0f}, "
              f"moyenne={mean(lengths):.0f}, max={max(lengths)}")
        print(f"Mots : min={min(word_counts)}, "
              f"médiane={median(word_counts):.0f}, "
              f"moyenne={mean(word_counts):.0f}, "
              f"max={max(word_counts)}")

    print(f"\nErreurs : {len(errors)}")
    for error in errors:
        print(f"  [ERREUR] {error}")

    print(f"\nAvertissements : {len(warnings)}")
    for warning in warnings:
        print(f"  [ATTENTION] {warning}")

    if errors:
        print("\nRÉSULTAT : ÉCHEC — corriger les erreurs avant les embeddings.")
        return False

    if warnings:
        print(
            "\nRÉSULTAT : À EXAMINER — vérifier les avertissements "
            "avant de continuer."
        )
    else:
        print("\nRÉSULTAT : VALIDATION TECHNIQUE RÉUSSIE.")

    return True


if __name__ == "__main__":
    sys.exit(0 if validate() else 1)
