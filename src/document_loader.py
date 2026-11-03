import json
from pathlib import Path

from pydantic import BaseModel, ValidationError


class SourceDocument(BaseModel):
    document_id: str
    title: str
    source_url: str
    source_type: str
    text: str
    retrieved: str = ""   # optional fields have defaults
    version: str = ""
    section: str = ""
    content_kind: str = "prose"
    source_record_id: str = ""
    data_category: str = ""
    cve_id: str = ""
    attack_id: str = ""
    vendor: str = ""
    product: str = ""
    date_added: str = ""
    due_date: str = ""
    known_ransomware_campaign_use: str = ""
    published_at: str = ""
    modified_at: str = ""
    vulnerability_status: str = ""
    cvss_summary: str = ""


def load_documents(path: Path) -> list[SourceDocument]:
    """Read sources.jsonl, validate every record, fail early with a precise message."""
    if not path.exists():
        raise FileNotFoundError(f"Knowledge base not found: {path}. Run scripts/build_sources.py first.")

    docs, seen = [], set()
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                doc = SourceDocument.model_validate(json.loads(line))
            except (json.JSONDecodeError, ValidationError) as exc:
                raise ValueError(f"{path.name}, line {line_no}: {exc}") from exc
            if not doc.text.strip():
                raise ValueError(f"{path.name}, line {line_no}: empty text for '{doc.document_id}'")
            if doc.document_id in seen:
                raise ValueError(f"{path.name}, line {line_no}: duplicate document_id '{doc.document_id}'")
            seen.add(doc.document_id)
            docs.append(doc)
    return docs
