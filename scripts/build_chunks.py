"""Pack reviewed content units into tokenizer-bounded RAG chunks."""

import json
import re
from collections import defaultdict
from pathlib import Path

from transformers import AutoTokenizer

from src.config import settings

ROOT = Path(__file__).resolve().parents[1]
UNIT_PATH = ROOT / "data" / "knowledge_base" / "units.jsonl"
OUTPUT_PATH = ROOT / "data" / "knowledge_base" / "chunks.jsonl"
TARGET_TOKENS = 350
OVERLAP_TOKENS = 40


def count_tokens(text, tokenizer):
    return len(tokenizer.encode(text, add_special_tokens=False))


def split_long_unit(text, tokenizer):
    """Split oversized text at whitespace without rewriting source characters."""
    if count_tokens(text, tokenizer) <= TARGET_TOKENS:
        return [text]
    atoms = re.findall(r"\S+\s*", text)
    pieces = []
    current = ""
    for atom in atoms:
        if current and count_tokens(current + atom, tokenizer) > TARGET_TOKENS:
            pieces.append(current)
            current = atom
        else:
            current += atom
    if current:
        pieces.append(current)
    return pieces


def overlap_suffix(text, tokenizer, max_tokens):
    """Keep an original-text suffix within the allowed overlap token count."""
    if max_tokens <= 0:
        return ""
    suffix = ""
    for atom in reversed(re.findall(r"\S+\s*", text)):
        candidate = atom + suffix
        if count_tokens(candidate, tokenizer) > max_tokens:
            break
        suffix = candidate
    return suffix


def pack_units(units, tokenizer):
    """Combine original-text units within the token target and overlap budget."""
    pieces = []
    for unit in units:
        pieces.extend(split_long_unit(unit["text"], tokenizer))
    chunks = []
    current = ""
    for piece in pieces:
        candidate = current + ("\n\n" if current else "") + piece
        if current and count_tokens(candidate, tokenizer) > TARGET_TOKENS:
            chunks.append(current.rstrip())
            available = max(
                0,
                TARGET_TOKENS - count_tokens(piece, tokenizer) - count_tokens("\n\n", tokenizer),
            )
            overlap = overlap_suffix(chunks[-1], tokenizer, min(OVERLAP_TOKENS, available))
            current = f"{overlap.rstrip()}\n\n{piece.lstrip()}" if overlap else piece
            while overlap and count_tokens(current, tokenizer) > TARGET_TOKENS:
                atoms = re.findall(r"\S+\s*", overlap)
                overlap = "".join(atoms[1:]) if len(atoms) > 1 else ""
                current = f"{overlap.rstrip()}\n\n{piece.lstrip()}" if overlap else piece
        else:
            current = candidate
    if current:
        chunks.append(current.rstrip())
    return chunks


def build_document_chunks(units, tokenizer):
    """Return chunk records inheriting source metadata from their units."""
    text_chunks = pack_units(units, tokenizer)
    base = {key: value for key, value in units[0].items()
            if key not in {"unit_id", "unit_index", "unit_kind", "text"}}
    output = []
    for index, content in enumerate(text_chunks, start=1):
        chunk = dict(base)
        chunk.update({
            "chunk_id": f"{base['document_id']}__chunk_{index:04d}",
            "chunk_index": index,
            "chunk_tokens": count_tokens(content, tokenizer),
            "text": content.strip(),
        })
        output.append(chunk)
    return output


def main():
    if not UNIT_PATH.exists():
        raise FileNotFoundError(f"Unités absentes : {UNIT_PATH}. Lancez scripts.build_units d'abord.")

    grouped = defaultdict(list)
    with UNIT_PATH.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            unit = json.loads(line)
            if not unit.get("text", "").strip():
                raise ValueError(f"Unité vide à la ligne {line_number}")
            grouped[unit["document_id"]].append(unit)

    tokenizer = AutoTokenizer.from_pretrained(
        settings.embedding_model, local_files_only=True
    )
    records = []
    for document_units in grouped.values():
        records.extend(build_document_chunks(document_units, tokenizer))

    OUTPUT_PATH.write_text(
        "\n".join(json.dumps(record, ensure_ascii=False) for record in records) + "\n",
        encoding="utf-8",
    )
    print(f"Chunks écrits : {len(records)} dans {OUTPUT_PATH}")
    print(f"Paramètres : cible={TARGET_TOKENS} tokens, overlap={OVERLAP_TOKENS} tokens")
    print(f"Maximum observé : {max((record['chunk_tokens'] for record in records), default=0)} tokens")


if __name__ == "__main__":
    main()
