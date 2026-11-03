"""Extract inspectable content units from sources.jsonl without a tokenizer."""

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "data" / "knowledge_base" / "sources.jsonl"
OUTPUT_PATH = ROOT / "data" / "knowledge_base" / "units.jsonl"

RECORD_SOURCES = {"cisa_kev", "nvd_cve"}


def split_paragraphs(text):
    """Group paragraphs, headings, lists, and fenced code into coherent blocks."""
    code_blocks = []

    def protect_code(match):
        code_blocks.append(match.group(0))
        return f"\n\n@@CODE_{len(code_blocks) - 1}@@\n\n"

    protected = re.sub(
        r"(?ms)^\s*(```|~~~)[^\n]*\n.*?^\1\s*$", protect_code, text.strip()
    )
    raw_blocks = [
        block.strip() for block in re.split(r"\n\s*\n", protected)
        if block.strip()
    ]
    blocks = []
    index = 0
    while index < len(raw_blocks):
        block = raw_blocks[index]
        if block.startswith("#") and index + 1 < len(raw_blocks):
            block = f"{block}\n\n{raw_blocks[index + 1]}"
            index += 1

        # Keep an explanatory lead-in with the list or code block it introduces.
        if block.rstrip().endswith(":") and index + 1 < len(raw_blocks):
            following = raw_blocks[index + 1]
            if (
                re.match(r"(?m)^\s*(?:[-*+]\s+|\d+[.)]\s+|o\s+)", following)
                or re.match(r"^@@CODE_\d+@@$", following)
            ):
                block = f"{block}\n\n{following}"
                index += 1
        elif blocks and (
            re.match(r"(?m)^\s*(?:[-*+]\s+|\d+[.)]\s+|o\s+)", block)
            and re.match(r"(?m)^\s*(?:[-*+]\s+|\d+[.)]\s+|o\s+)", blocks[-1])
        ):
            blocks[-1] = f"{blocks[-1]}\n{block}"
            index += 1
            continue
        blocks.append(block)
        index += 1

    for index, code in enumerate(code_blocks):
        marker = f"@@CODE_{index}@@"
        for block_index, block in enumerate(blocks):
            if marker in block:
                blocks[block_index] = block.replace(marker, code)
                break
    return blocks


def extract_units(document):
    """Apply unit boundaries appropriate to the document's source type."""
    source_type = document.get("source_type", "")
    text = document.get("text", "").strip()
    if not text:
        return []

    if source_type in RECORD_SOURCES or (
        source_type == "cisa_advisory" and document.get("cve_id")
    ):
        # A CVE record's fields form one coherent piece of evidence.
        parts = [("structured_record", text)]
    else:
        # Preserve structural blocks; in MITRE descriptions, keep the
        # technique identity line together with its first explanatory paragraph.
        blocks = split_paragraphs(text)
        if source_type == "mitre_attack" and document.get("section", "").casefold() == "description" and len(blocks) > 1:
            blocks = [f"{blocks[0]}\n\n{blocks[1]}", *blocks[2:]]
        parts = [("structural_block", block) for block in blocks]

    units = []
    for index, (unit_kind, content) in enumerate(parts, start=1):
        unit = {key: value for key, value in document.items() if key != "text"}
        unit.update({
            "unit_id": f"{document['document_id']}__unit_{index:04d}",
            "unit_index": index,
            "unit_kind": unit_kind,
            "text": content,
        })
        units.append(unit)
    return units


def main():
    if not SOURCE_PATH.exists():
        raise FileNotFoundError(f"Corpus absent : {SOURCE_PATH}. Construisez-le d'abord.")

    units = []
    source_counts = Counter()
    with SOURCE_PATH.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            document = json.loads(line)
            try:
                extracted = extract_units(document)
            except (KeyError, TypeError) as exc:
                raise ValueError(
                    f"Document invalide à la ligne {line_number}: {exc}"
                ) from exc
            units.extend(extracted)
            source_counts[document.get("source_type", "unknown")] += len(extracted)

    OUTPUT_PATH.write_text(
        "\n".join(json.dumps(unit, ensure_ascii=False) for unit in units) + "\n",
        encoding="utf-8",
    )
    print(f"Unités écrites : {len(units)} dans {OUTPUT_PATH}")
    print(f"Unités par source : {dict(source_counts)}")


if __name__ == "__main__":
    main()
