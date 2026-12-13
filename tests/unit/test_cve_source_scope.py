import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from scripts.build_sources import extract_record_metadata, parse
from scripts.collect_cti_sources import format_csaf_advisory, write_record
from src.document_loader import SourceDocument
from src.rag.generation import _format_context


def _minimal_csaf_advisory(
    *,
    vendor: str | None = "Siemens",
    advisory_title: str = "SIMATIC S7-1500 CPU 1518(F)-4 PN/DP MFP",
    affected_product: str = "SIMATIC CPU >= V3.1.7",
    product_family: str = "SIMATIC",
) -> dict:
    product_branches = []
    if vendor:
        product_branches = [{
            "category": "vendor",
            "name": vendor,
            "branches": [{
                "category": "product_name",
                "name": product_family,
                "product": {"product_id": "PID-1", "name": affected_product},
            }],
        }]

    return {
        "document": {"title": advisory_title},
        "product_tree": {"branches": product_branches},
        "vulnerabilities": [{
            "cve": "CVE-2021-41617",
            "cwe": {"id": "CWE-311", "name": "Missing Encryption of Sensitive Data"},
            "notes": [{
                "category": "description",
                "title": "CVE Description",
                "text": "sshd in OpenSSH 6.2 through 8.7 allows privilege escalation.",
            }],
            "product_status": {"known_affected": ["PID-1"]},
            "remediations": [{
                "category": "mitigation",
                "product_ids": ["PID-1"],
                "details": "Restrict access to trusted personnel.",
            }],
        }],
    }


def test_csaf_formatter_preserves_vendor_product_component_and_cwe_scope() -> None:
    formatted = format_csaf_advisory(_minimal_csaf_advisory())

    assert formatted is not None
    record = formatted["vulnerabilities"][0]
    assert record["metadata"] == {
        "vendor": "Siemens",
        "vendors": ["Siemens"],
        "product": "SIMATIC S7-1500 CPU 1518(F)-4 PN/DP MFP",
        "component": "sshd (OpenSSH)",
        "affected_versions": "SIMATIC CPU >= V3.1.7",
        "remediation_scope": "product_specific",
        "scope_label": "Siemens SIMATIC",
        "cwe_id": "CWE-311",
        "cwe_attribution": "CISA CSAF advisory",
    }
    assert "s'applique à SIMATIC CPU >= V3.1.7" in record["text"]
    assert "Restrict access to trusted personnel." in record["text"]


def _multi_vendor_mitsubishi_csaf() -> dict:
    return {
        "document": {"title": "Mitsubishi Electric and Iconics GENESIS products"},
        "product_tree": {"branches": [
            {
                "category": "vendor",
                "name": "Mitsubishi Electric",
                "branches": [{
                    "category": "product_name",
                    "name": "GENESIS64",
                    "branches": [{
                        "category": "product_version",
                        "name": "<=10.97.3",
                        "product": {
                            "product_id": "ME-GENESIS64",
                            "name": "Mitsubishi Electric GENESIS64 <=10.97.3",
                        },
                    }],
                }],
            },
            {
                "category": "vendor",
                "name": "Mitsubishi Electric Iconics Digital Solutions",
                "branches": [{
                    "category": "product_name",
                    "name": "GENESIS64",
                    "branches": [{
                        "category": "product_version",
                        "name": "<=10.97.3",
                        "product": {
                            "product_id": "ICONICS-GENESIS64",
                            "name": (
                                "Mitsubishi Electric Iconics Digital Solutions "
                                "GENESIS64 <=10.97.3"
                            ),
                        },
                    }],
                }],
            },
        ]},
        "vulnerabilities": [
            {
                "cve": "CVE-2023-4863",
                "product_status": {
                    "known_affected": ["ME-GENESIS64", "ICONICS-GENESIS64"],
                },
                "scores": [{
                    "cvss_v3": {
                        "version": "3.1",
                        "baseScore": 7.4,
                        "baseSeverity": "HIGH",
                    },
                }],
                "remediations": [{
                    "category": "vendor_fix",
                    "product_ids": ["ME-GENESIS64", "ICONICS-GENESIS64"],
                    "details": "Update both affected GENESIS64 product lines.",
                }],
            },
            {
                "cve": "CVE-2026-16438",
                "product_status": {"known_affected": ["ICONICS-GENESIS64"]},
            },
        ],
    }


def test_csaf_cve_keeps_both_vendors_for_products_under_both_roots() -> None:
    formatted = format_csaf_advisory(_multi_vendor_mitsubishi_csaf())

    assert formatted is not None
    both_vendors, one_vendor = formatted["vulnerabilities"]
    assert both_vendors["cve_id"] == "CVE-2023-4863"
    assert both_vendors["metadata"]["vendor"] == ""
    assert both_vendors["metadata"]["vendors"] == [
        "Mitsubishi Electric",
        "Mitsubishi Electric Iconics Digital Solutions",
    ]
    assert "Mitsubishi Electric GENESIS64 <=10.97.3" in both_vendors["text"]
    assert "Mitsubishi Electric Iconics Digital Solutions GENESIS64 <=10.97.3" in (
        both_vendors["text"]
    )
    assert "CVSS 3.1: 7.4 (HIGH)" in both_vendors["text"]
    assert "Update both affected GENESIS64 product lines." in both_vendors["text"]

    assert one_vendor["cve_id"] == "CVE-2026-16438"
    assert one_vendor["metadata"]["vendor"] == "Mitsubishi Electric Iconics Digital Solutions"
    assert one_vendor["metadata"]["vendors"] == [
        "Mitsubishi Electric Iconics Digital Solutions",
    ]


@pytest.mark.parametrize(
    ("advisory", "expected_vendor", "expected_scope"),
    [
        (
            _minimal_csaf_advisory(
                vendor="The EPICS Community",
                advisory_title="EPICS Base",
                affected_product="EPICS Base <=7.0.10",
                product_family="EPICS Base",
            ),
            "The EPICS Community",
            "The EPICS Community",
        ),
        (
            _minimal_csaf_advisory(
                vendor="Mitsubishi Electric",
                advisory_title="Mitsubishi Electric GENESIS64",
                affected_product="GENESIS64 <=10.97.3",
                product_family="GENESIS64",
            ),
            "Mitsubishi Electric",
            "Mitsubishi Electric",
        ),
        (
            _minimal_csaf_advisory(vendor=None, advisory_title="Unknown vendor product"),
            "",
            "",
        ),
        (
            _minimal_csaf_advisory(
                vendor="Siemens",
                advisory_title="Siemens Software Center",
                affected_product="Siemens Software Center < V4.0.9.8",
                product_family="Software Center",
            ),
            "Siemens",
            "Siemens",
        ),
    ],
    ids=("epics", "mitsubishi", "vendor-absent", "siemens-non-simatic"),
)
def test_csaf_scope_uses_only_supported_vendor_and_product_evidence(
    advisory: dict,
    expected_vendor: str,
    expected_scope: str,
) -> None:
    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    metadata = formatted["vulnerabilities"][0]["metadata"]
    assert metadata["vendor"] == expected_vendor
    assert metadata["vendors"] == ([expected_vendor] if expected_vendor else [])
    assert metadata["scope_label"] == expected_scope
    assert "SIMATIC" not in metadata["scope_label"]


def test_csaf_product_metadata_keeps_advisory_title_semantics() -> None:
    advisory = _minimal_csaf_advisory(
        vendor="Mitsubishi Electric",
        advisory_title="Mitsubishi Electric GENESIS advisory title",
        affected_product="GENESIS64 <=10.97.3",
        product_family="GENESIS64",
    )

    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    assert formatted["vulnerabilities"][0]["metadata"]["product"] == (
        "Mitsubishi Electric GENESIS advisory title"
    )


def test_collector_writes_descriptive_section_and_structured_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr("scripts.collect_cti_sources.CURATED", tmp_path)
    write_record(
        "record", "title", "https://example.test/advisory", "cisa_advisory",
        "version", "CVE: CVE-2021-41617", section="CVE-2021-41617",
        metadata={
            "vendor": "Siemens",
            "vendors": ["Siemens"],
            "scope_label": "Siemens SIMATIC",
        },
    )

    written = (tmp_path / "record.md").read_text(encoding="utf-8")
    assert "vendor: Siemens" in written
    assert 'vendors: ["Siemens"]' in written
    assert "scope_label: Siemens SIMATIC" in written
    assert "## CVE-2021-41617" in written
    assert "## Intel" not in written

    metadata, sections = parse(tmp_path / "record.md")
    heading, text = sections[0]
    record_metadata = extract_record_metadata(metadata, heading, text, tmp_path / "record.md")
    assert record_metadata["vendor"] == "Siemens"
    assert record_metadata["vendors"] == ["Siemens"]
    assert record_metadata["scope_label"] == "Siemens SIMATIC"


def test_source_builder_backfills_plural_vendor_for_legacy_and_unknown_documents() -> None:
    source_path = Path("legacy.md")
    legacy = extract_record_metadata(
        {"source_type": "cisa_advisory", "vendor": "OpenBSD"},
        "CVE-2021-41617",
        "CVE: CVE-2021-41617",
        source_path,
    )
    unknown = extract_record_metadata(
        {"source_type": "cisa_advisory"},
        "CVE-2021-41617",
        "CVE: CVE-2021-41617",
        source_path,
    )

    assert legacy["vendor"] == "OpenBSD"
    assert legacy["vendors"] == ["OpenBSD"]
    assert unknown["vendor"] == ""
    assert unknown["vendors"] == []


def test_source_document_preserves_vendor_list_and_defaults_for_legacy_input() -> None:
    required_fields = {
        "document_id": "doc-1",
        "title": "Example advisory",
        "source_url": "https://example.test/advisory",
        "source_type": "cisa_advisory",
        "text": "CVE: CVE-2021-41617",
    }
    vendors = ["Mitsubishi Electric", "Mitsubishi Electric Iconics Digital Solutions"]

    multi_vendor = SourceDocument.model_validate({
        **required_fields,
        "vendor": "",
        "vendors": vendors,
    })
    explicit_empty = SourceDocument.model_validate({
        **required_fields,
        "vendor": "",
        "vendors": [],
    })
    legacy = SourceDocument.model_validate({**required_fields, "vendor": "OpenBSD"})
    unknown = SourceDocument.model_validate(required_fields)

    assert multi_vendor.vendor == ""
    assert multi_vendor.vendors == vendors
    assert explicit_empty.vendor == ""
    assert explicit_empty.vendors == []
    assert legacy.vendor == "OpenBSD"
    assert legacy.vendors == ["OpenBSD"]
    assert unknown.vendor == ""
    assert unknown.vendors == []


def test_source_document_accepts_coherent_single_vendor() -> None:
    document = SourceDocument.model_validate({
        "document_id": "doc-1",
        "title": "Example advisory",
        "source_url": "https://example.test/advisory",
        "source_type": "cisa_advisory",
        "text": "CVE: CVE-2021-41617",
        "vendor": "OpenBSD",
        "vendors": ["OpenBSD"],
    })

    assert document.vendor == "OpenBSD"
    assert document.vendors == ["OpenBSD"]


def test_source_document_derives_compatibility_vendor_from_plural_source() -> None:
    document = SourceDocument.model_validate({
        "document_id": "doc-1",
        "title": "Example advisory",
        "source_url": "https://example.test/advisory",
        "source_type": "cisa_advisory",
        "text": "CVE: CVE-2021-41617",
        "vendors": ["OpenBSD"],
    })

    assert document.vendor == "OpenBSD"
    assert document.vendors == ["OpenBSD"]


@pytest.mark.parametrize(
    ("vendor", "vendors"),
    [
        ("OpenBSD", []),
        ("OpenBSD", ["FreeBSD"]),
        ("OpenBSD", ["OpenBSD", "FreeBSD"]),
    ],
    ids=("vendor-with-empty-list", "vendor-mismatch", "scalar-with-multiple"),
)
def test_source_document_rejects_contradictory_vendor_fields(
    vendor: str,
    vendors: list[str],
) -> None:
    with pytest.raises(ValidationError, match="vendor must be empty"):
        SourceDocument.model_validate({
            "document_id": "doc-1",
            "title": "Example advisory",
            "source_url": "https://example.test/advisory",
            "source_type": "cisa_advisory",
            "text": "CVE: CVE-2021-41617",
            "vendor": vendor,
            "vendors": vendors,
        })


def test_csaf_unresolved_affected_product_id_is_reported_and_blocks_scalar_vendor(
    caplog: pytest.LogCaptureFixture,
) -> None:
    advisory = _minimal_csaf_advisory()
    advisory["document"]["tracking"] = {"id": "ADV-TEST-1"}
    advisory["vulnerabilities"][0]["product_status"]["known_affected"] = ["MISSING-PID"]

    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    metadata = formatted["vulnerabilities"][0]["metadata"]
    assert metadata["vendor"] == ""
    assert metadata["vendors"] == []
    assert "ADV-TEST-1" in caplog.text
    assert "MISSING-PID" in caplog.text


def test_csaf_mixed_resolved_and_unresolved_products_keeps_known_vendors_but_no_scalar(
    caplog: pytest.LogCaptureFixture,
) -> None:
    advisory = _minimal_csaf_advisory()
    advisory["document"]["tracking"] = {"id": "ADV-TEST-2"}
    advisory["vulnerabilities"][0]["product_status"]["known_affected"].append("MISSING-PID")

    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    metadata = formatted["vulnerabilities"][0]["metadata"]
    assert metadata["vendor"] == ""
    assert metadata["vendors"] == ["Siemens"]
    assert "ADV-TEST-2" in caplog.text
    assert "MISSING-PID" in caplog.text


@pytest.mark.parametrize("known_affected", [None, []], ids=("absent", "empty"))
def test_csaf_missing_or_empty_known_affected_does_not_invent_vendor(
    known_affected: list[str] | None,
) -> None:
    advisory = _minimal_csaf_advisory()
    if known_affected is None:
        advisory["vulnerabilities"][0]["product_status"].pop("known_affected")
    else:
        advisory["vulnerabilities"][0]["product_status"]["known_affected"] = known_affected

    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    metadata = formatted["vulnerabilities"][0]["metadata"]
    assert metadata["vendor"] == ""
    assert metadata["vendors"] == []


def test_csaf_product_without_vendor_is_not_reported_as_missing_product(
    caplog: pytest.LogCaptureFixture,
) -> None:
    advisory = _minimal_csaf_advisory(vendor=None)
    advisory["product_tree"]["branches"] = [{
        "category": "product_name",
        "name": "Product with unknown supplier",
        "product": {"product_id": "PID-1", "name": "Product with unknown supplier"},
    }]

    formatted = format_csaf_advisory(advisory)

    assert formatted is not None
    metadata = formatted["vulnerabilities"][0]["metadata"]
    assert metadata["vendor"] == ""
    assert metadata["vendors"] == []
    assert "absent from product_tree" not in caplog.text


def test_curated_openssh_source_keeps_upstream_provenance_and_scope():
    source_path = Path("data/curated/cti/openssh_cve_2021_41617.md")
    metadata, sections = parse(source_path)
    heading, text = sections[0]
    record_metadata = extract_record_metadata(metadata, heading, text, source_path)

    assert metadata["source_url"] == "https://www.openssh.org/txt/release-8.8"
    assert metadata["retrieved"] == "2026-12-10"
    assert record_metadata["cve_id"] == "CVE-2021-41617"
    assert record_metadata["vendor"] == "OpenBSD"
    assert record_metadata["product"] == "OpenSSH"
    assert record_metadata["component"] == "sshd"
    assert record_metadata["fixed_version"] == "OpenSSH 8.8"
    assert "s'applique à OpenSSH" in text


def test_context_passes_scope_and_cwe_attribution_to_the_model():
    document = SimpleNamespace(
        id="chunk-1",
        page_content="CVE: CVE-2021-41617",
        metadata={
            "chunk_id": "chunk-1",
            "source_type": "cisa_advisory",
            "vendor": "Siemens",
            "product": "SIMATIC CPU",
            "component": "OpenSSH sshd",
            "remediation_scope": "product_specific",
            "scope_label": "Siemens SIMATIC",
            "cwe_id": "CWE-311",
            "cwe_attribution": "CISA CSAF advisory",
        },
    )

    context, _ = _format_context([document])

    for expected in (
        "vendor=Siemens", "product=SIMATIC CPU", "component=OpenSSH sshd",
        "remediation_scope=product_specific", "scope_label=Siemens SIMATIC",
        "cwe_id=CWE-311", "cwe_attribution=CISA CSAF advisory",
    ):
        assert expected in context


def test_phase1_answer_golden_case_is_present_and_scoped():
    path = Path("evaluation/answers/answer_golden_v1.jsonl")
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    case = next(item for item in records if item["case_id"] == "answer_cve_2021_41617_scope_001")

    assert "CVE-2021-41617" in case["query"]
    assert any("SIMATIC" in phrase for phrase in case["forbidden_claims"])
    assert any("OpenSSH" in claim["claim"] for claim in case["required_claims"])
    assert any("SIMATIC" in claim["claim"] for claim in case["required_claims"])
    assert case["review_status"] == "checked_against_local_source_chunks"

    chunk_path = Path("data/knowledge_base/chunks.jsonl")
    chunks = {
        chunk["chunk_id"]: chunk
        for chunk in (
            json.loads(line)
            for line in chunk_path.read_text(encoding="utf-8").splitlines()
        )
    }
    expected_ids = set(case["expected_chunk_ids"])
    assert expected_ids <= chunks.keys()

    openssh = chunks["openssh_cve_2021_41617__security_fix__chunk_0001"]
    assert openssh["scope_label"] == "OpenSSH"
    assert "OpenSSH 8.8" in openssh["text"]
    siemens = [
        chunks[chunk_id]
        for chunk_id in expected_ids
        if chunks[chunk_id].get("scope_label") == "Siemens SIMATIC"
    ]
    assert len(siemens) == 4
    assert all("OpenSSH 8.8" not in chunk["text"] for chunk in siemens)
