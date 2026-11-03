"""Create sentence-level units for later structure-aware chunking."""

import json
from pathlib import Path

from src.text_processing import split_sentences

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "data" / "knowledge_base" / "sources.jsonl"
OUTPUT_PATH = ROOT / "data" / "knowledge_base" / "sentences.jsonl"


def main():
    if not SOURCE_PATH.exists():
        raise FileNotFoundError(f"Corpus absent : {SOURCE_PATH}. Construisez-le d'abord.")

    records = []
    section_count = 0
    with SOURCE_PATH.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            document = json.loads(line)
            section_count += 1
            for index, sentence in enumerate(split_sentences(document["text"]), start=1):
                records.append({
                    "sentence_id": f"{document['document_id']}__s{index:04d}",
                    "document_id": document["document_id"],
                    "sentence_index": index,
                    "title": document["title"],
                    "source_url": document["source_url"],
                    "source_type": document["source_type"],
                    "retrieved": document["retrieved"],
                    "version": document["version"],
                    "text": sentence,
                })

    OUTPUT_PATH.write_text(
        "\n".join(json.dumps(record, ensure_ascii=False) for record in records) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(records)} sentences from {section_count} source sections to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
