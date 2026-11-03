"""Inspect possible structural boundaries in sources.jsonl without changing it."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = ROOT / "data" / "knowledge_base" / "sources.jsonl"

PAGE_MARKER = re.compile(r"\[\[PAGE:(\d+);PRINTED:([^\]]+)\]\]")
TABLE_HINTS = re.compile(
    r"\b(?:CSF Element|Description|Priority|Recommendations)\s*:",
    re.IGNORECASE,
)


def inspect_record(record):
    """Return simple, reviewable structural clues for one source record."""
    text = record.get("text", "")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    page_markers = PAGE_MARKER.findall(text)

    # Treat short, standalone lines as heading candidates, not confirmed headings.
    heading_candidates = [
        line for line in lines
        if len(line) <= 100
        and not line.endswith((".", ";", ","))
        and not line.startswith(("[[PAGE:", "- ", "* "))
    ][:8]

    table_lines = [line for line in lines if TABLE_HINTS.search(line)]

    return {
        "document_id": record.get("document_id", "(sans identifiant)"),
        "source_type": record.get("source_type", "(inconnu)"),
        "title": record.get("title", "(sans titre)"),
        "characters": len(text),
        "paragraphs": len([part for part in re.split(r"\n\s*\n", text) if part.strip()]),
        "page_markers": page_markers,
        "heading_candidates": heading_candidates,
        "table_hint_count": len(table_lines),
        "table_examples": table_lines[:2],
        "preview": text[:240].replace("\n", " "),
    }


def main():
    if not CORPUS_PATH.exists():
        raise FileNotFoundError(f"Corpus introuvable : {CORPUS_PATH}")

    print(f"Diagnostic en lecture seule : {CORPUS_PATH}\n")
    with CORPUS_PATH.open(encoding="utf-8") as corpus:
        for line_number, line in enumerate(corpus, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            info = inspect_record(record)
            print(f"[{line_number}] {info['document_id']} ({info['source_type']})")
            print(f"  Titre : {info['title']}")
            print(f"  Taille : {info['characters']} caractères ; {info['paragraphs']} paragraphes")
            print(f"  Repères de page : {info['page_markers'] or 'aucun'}")
            print(f"  Candidats de titres : {info['heading_candidates'] or 'aucun détecté'}")
            print(f"  Indices de tableaux : {info['table_hint_count']}")
            for example in info["table_examples"]:
                print(f"    Exemple : {example[:180]}")
            print(f"  Début du texte : {info['preview']}...\n")


if __name__ == "__main__":
    main()
