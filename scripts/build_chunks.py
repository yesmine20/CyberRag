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
    # Tokenize without asking the tokenizer to prepare a model input. This is
    # only a length calculation, so long source units must not trigger the
    # model's maximum-sequence warning before they are split into chunks.
    return len(tokenizer.tokenize(text, verbose=False))


def split_long_unit(text, tokenizer, max_tokens=TARGET_TOKENS):
    """Split oversized text at whitespace without rewriting source characters."""
    if count_tokens(text, tokenizer) <= max_tokens:
        return [text]
    atoms = re.findall(r"\S+\s*", text)
    pieces = []
    current = ""
    for atom in atoms:
        if current and count_tokens(current + atom, tokenizer) > max_tokens:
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


def is_section_heading(line):
    return line.endswith(":") and not line.startswith(("-", "*", "+"))


def complete_line_overlap(lines, tokenizer):
    """Return a suffix of whole lines that fits the overlap token budget."""
    overlap = []
    for line in reversed(lines):
        if is_section_heading(line):
            continue
        candidate = [line, *overlap]
        if count_tokens("\n".join(candidate), tokenizer) > OVERLAP_TOKENS:
            break
        overlap = candidate
    return overlap


def pack_cve_record(text, tokenizer, context_prefix):
    """Chunk a CSAF CVE record at line boundaries and retain its CVE context."""
    context_tokens = count_tokens(context_prefix, tokenizer)
    content_budget = TARGET_TOKENS - context_tokens - count_tokens("\n\n", tokenizer)

    def render(lines):
        content = "\n".join(lines).strip()
        return f"{context_prefix}\n\n{content}" if content else context_prefix

    def fits(lines):
        return count_tokens(render(lines), tokenizer) <= TARGET_TOKENS

    entries = []
    active_heading = None
    for original_line in text.splitlines():
        line = original_line.strip()
        if not line:
            continue
        if is_section_heading(line):
            active_heading = line
            entries.append((line, active_heading, True))
            continue

        # Product/version rows and remediation rows stay whole whenever they
        # fit. Only an exceptionally long individual line uses word splitting.
        line_budget = content_budget
        if active_heading:
            line_budget -= count_tokens(active_heading, tokenizer) + 1
        line_pieces = split_long_unit(line, tokenizer, max(1, line_budget))
        for piece_index, piece in enumerate(line_pieces):
            if piece_index:
                piece = f"Continuation: {piece.strip()}"
            entries.append((piece.strip(), active_heading, False))

    chunks = []
    current = []
    current_heading = None

    for line, line_heading, is_heading in entries:
        candidate = [*current, line]
        if not current or fits(candidate):
            current = candidate
            if is_heading:
                current_heading = line
            continue

        chunks.append(render(current).strip())
        overlap = complete_line_overlap(current, tokenizer)
        carry = []
        if not is_heading and line_heading:
            carry.append(line_heading)
        carry.extend(item for item in overlap if item not in carry)

        while carry and not fits([*carry, line]):
            carry.pop(0)
        current = [*carry, line]
        current_heading = line if is_heading else line_heading or current_heading

        # A single pathological line can exceed the budget even after its
        # whitespace split. Retain it; the final assertion below will expose it.
        if not fits(current):
            chunks.append(render(current).strip())
            current = []
            current_heading = None

    if current:
        chunks.append(render(current).strip())

    oversized = [chunk for chunk in chunks if count_tokens(chunk, tokenizer) > TARGET_TOKENS]
    if oversized:
        raise ValueError(
            f"Un chunk CVE dépasse {TARGET_TOKENS} tokens après découpage "
            f"({count_tokens(oversized[0], tokenizer)} tokens)"
        )
    return chunks


def build_document_chunks(units, tokenizer):
    """Return chunk records inheriting source metadata from their units."""
    base = {key: value for key, value in units[0].items()
            if key not in {"unit_id", "unit_index", "unit_kind", "text"}}
    if base.get("source_type") == "cisa_advisory" and base.get("cve_id"):
        context_prefix = f"CISA advisory | CVE: {base['cve_id']}"
        source_text = "\n".join(unit["text"] for unit in units)
        text_chunks = pack_cve_record(source_text, tokenizer, context_prefix)
    else:
        text_chunks = pack_units(units, tokenizer)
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
