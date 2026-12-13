import json
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError, model_validator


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
    vendors: list[str] = Field(default_factory=list)
    product: str = ""
    date_added: str = ""
    due_date: str = ""
    known_ransomware_campaign_use: str = ""
    published_at: str = ""
    modified_at: str = ""
    vulnerability_status: str = ""
    cvss_summary: str = ""

    @model_validator(mode="before")
    @classmethod
    def backfill_legacy_vendors(cls, values):
        if isinstance(values, dict):
            if "vendors" not in values:
                vendor = values.get("vendor", "")
                values = {**values, "vendors": [vendor] if vendor else []}
            elif "vendor" not in values and isinstance(values["vendors"], list):
                vendors = values["vendors"]
                values = {**values, "vendor": vendors[0] if len(vendors) == 1 else ""}
        return values

    @model_validator(mode="after")
    def validate_vendor_consistency(self):
        expected_vendor = self.vendors[0] if len(self.vendors) == 1 else ""
        if self.vendor != expected_vendor:
            raise ValueError(
                "vendor must be empty unless vendors contains exactly one matching supplier"
            )
        return self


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
