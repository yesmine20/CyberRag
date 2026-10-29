import json
import re
from pathlib import Path

from src.text_processing import normalize_text

ROOT = Path(__file__).resolve().parent.parent
CURATED = ROOT / "data" / "curated"
OUT = ROOT / "data" / "knowledge_base" / "sources.jsonl"


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def parse(path: Path):
    head, _, body = path.read_text(encoding="utf-8").partition("\n---\n")
    meta = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
    sections, current = [], None
    for line in body.splitlines():
        if line.startswith("## "):
            current = [line[3:].strip(), []]
            sections.append(current)
        elif current is not None:
            current[1].append(line)
    return meta, [(h, normalize_text("\n".join(b))) for h, b in sections]


def main():
    records, seen = [], set()
    for path in sorted(CURATED.glob("*.md")):
        meta, sections = parse(path)
        for heading, text in sections:
            if not text:
                continue
            doc_id = f"{path.stem}__{slug(heading)}"
            if doc_id in seen:
                raise ValueError(f"Duplicate document_id: {doc_id} (rename one heading)")
            seen.add(doc_id)
            records.append({
                "document_id": doc_id,
                "title": f'{meta["title"]} - {heading}',
                "source_url": meta["source_url"],
                "source_type": meta["source_type"],
                "retrieved": meta.get("retrieved", ""),
                "version": meta.get("version", ""),
                "text": text,
            })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
    print(f"Wrote {len(records)} records to {OUT}")


if __name__ == "__main__":
    main()
