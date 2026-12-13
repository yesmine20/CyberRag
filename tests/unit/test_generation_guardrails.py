from types import SimpleNamespace

from src.rag.generation import (
    _cve_answer_is_complete,
    _cve_fallback_answer,
    _enforce_structured_fields,
    _extract_cisa_cve_facts,
    _normalize_citations,
)


def _document(
    text: str,
    source_type: str = "cisa_advisory",
    chunk_id: str = "chunk-1",
) -> SimpleNamespace:
    return SimpleNamespace(
        page_content=text,
        metadata={"source_type": source_type, "chunk_id": chunk_id},
    )


def test_unrequested_cwe_absence_claim_is_removed() -> None:
    answer = (
        "CVE-2021-41617 permits privilege escalation.\n\n"
        "The sources do not provide a CWE for this vulnerability."
    )
    documents = [_document("CVE: CVE-2021-41617\nCWE: CWE-311 Missing Encryption of Sensitive Data")]

    result = _enforce_structured_fields(answer, "Que sait-on de cette CVE ?", documents)

    assert "privilege escalation" in result
    assert "do not provide a CWE" not in result
    assert "CWE-311" not in result


def test_requested_cwe_is_replaced_with_source_attributed_chunk_value() -> None:
    answer = "La CWE est CWE-273 Improper Check for Dropped Privileges."
    documents = [_document("CVE: CVE-2021-41617\nCWE: CWE-311 Missing Encryption of Sensitive Data")]

    result = _enforce_structured_fields(answer, "Quelle est la CWE ?", documents)
    normalized, warnings = _normalize_citations(result, {"s1": "chunk-1"})

    assert "CWE-311 Missing Encryption of Sensitive Data" in normalized
    assert "CISA advisory [chunk-1]" in normalized
    assert "CWE-273" not in normalized
    assert warnings == []


def test_conflicting_cwe_values_remain_separately_attributed() -> None:
    documents = [
        _document("CWE: CWE-311 Missing Encryption of Sensitive Data", "cisa_advisory"),
        _document("CWE-273 Improper Check for Dropped Privileges", "vendor_advisory"),
    ]

    result = _enforce_structured_fields("", "Indique la CWE.", documents)

    assert "CWE-311 Missing Encryption of Sensitive Data" in result
    assert "CWE-273 Improper Check for Dropped Privileges" in result
    assert "CISA advisory [S1]" in result
    assert "vendor_advisory [S2]" in result


def test_requested_cvss_comes_from_chunks_not_model_text() -> None:
    answer = "Le score est 9.8 CRITICAL."
    documents = [_document("Scores: CVSS 3.1: 7.0 (HIGH)")]

    result = _enforce_structured_fields(answer, "Quel est le score CVSS ?", documents)
    normalized, warnings = _normalize_citations(result, {"s1": "chunk-1"})

    assert "CVSS 3.1 : 7.0 (HIGH)" in normalized
    assert "[chunk-1]" in normalized
    assert "9.8 CRITICAL" not in normalized
    assert warnings == []


def test_cisa_cve_description_and_remediations_keep_chunk_provenance() -> None:
    documents = [
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "CVE Description: sshd in OpenSSH 6.2 through 8.x before 8.8 allows "
            "privilege escalation because supplemental groups are not initialized.\n"
            "Known affected products/versions:\n- SIMATIC product >= V3.1.7",
            chunk_id="chunk-1",
        ),
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "Remediations:\n- mitigation; s'applique à SIMATIC product >= V3.1.7: "
            "Limit access to the interactive shell to trusted personnel only.",
            chunk_id="chunk-2",
        ),
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "Remediations:\n- mitigation; s'applique à SIMATIC product >= V3.1.7: "
            "Only build and run applications from trusted sources.",
            chunk_id="chunk-3",
        ),
    ]

    descriptions, remediations = _extract_cisa_cve_facts(documents)

    assert len(descriptions) == 1
    assert "OpenSSH" in descriptions[0].value
    assert descriptions[0].chunk_id == "chunk-1"
    assert [fact.chunk_id for fact in remediations] == ["chunk-2", "chunk-3"]
    assert "trusted personnel" in remediations[0].value
    assert "trusted sources" in remediations[1].value


def test_cve_remediations_require_their_product_scope() -> None:
    documents = [
        _document(
            "CVE: CVE-2021-41617\nRemediations:\n"
            "- mitigation; s'applique à SIMATIC: limit shell access.",
            chunk_id="siemens-1",
        ),
        _document(
            "CVE: CVE-2021-41617\nRemediations:\n"
            "- upstream_fix; s'applique à OpenSSH: fix included in OpenSSH 8.8.",
            source_type="upstream_release",
            chunk_id="openssh-1",
        ),
    ]
    documents[0].metadata.update({"scope_label": "Siemens SIMATIC"})
    documents[1].metadata.update({"scope_label": "OpenSSH"})

    _, remediations = _extract_cisa_cve_facts(documents)
    question = "Quelles sont les mesures pour CVE-2021-41617 ?"
    unscoped = (
        "Mesures d'atténuation :\n"
        "La mitigation limite l'accès au shell [S1]. Le correctif est inclus en 8.8 [S2]."
    )

    assert [fact.scope_label for fact in remediations] == ["Siemens SIMATIC", "OpenSSH"]
    assert not _cve_answer_is_complete(unscoped, question, [], remediations)

    fallback = _cve_fallback_answer(question, [], remediations)
    assert "Siemens SIMATIC" in fallback
    assert "OpenSSH" in fallback
    assert "mitigation;" not in fallback
    assert "upstream_fix;" not in fallback
    assert "Correctif amont" in fallback
    assert _cve_answer_is_complete(fallback, question, [], remediations)


def test_upstream_cve_description_is_preferred_to_downstream_advisory_summary() -> None:
    documents = [
        _document(
            "CVE: CVE-2021-41617\n"
            "CVE Description: Vendor-specific summary of the OpenSSH issue.\n"
            "Remediations:\n- mitigation; s'applique à SIMATIC: restrict access.",
            chunk_id="siemens-1",
        ),
        _document(
            "CVE: CVE-2021-41617\n"
            "OpenSSH release notes: sshd in OpenSSH 6.2 through 8.7 had a "
            "supplemental-groups privilege escalation issue.\n"
            "Remediations:\n- upstream_fix; s'applique à OpenSSH: fixed in 8.8.",
            source_type="upstream_release",
            chunk_id="openssh-1",
        ),
    ]
    documents[0].metadata.update({"scope_label": "Siemens SIMATIC"})
    documents[1].metadata.update({"scope_label": "OpenSSH"})

    descriptions, _ = _extract_cisa_cve_facts(documents)

    assert len(descriptions) == 1
    assert descriptions[0].chunk_id == "openssh-1"
    assert "OpenSSH 6.2 through 8.7" in descriptions[0].value


def test_missing_requested_description_uses_cited_cve_fallback() -> None:
    documents = [
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "CVE Description: OpenSSH before 8.8 allows privilege escalation.\n"
            "Known affected products/versions:\n- SIMATIC product >= V3.1.7",
            chunk_id="chunk-1",
        ),
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "Remediations:\n- mitigation; s'applique à SIMATIC product >= V3.1.7: "
            "Limit access to the interactive shell to trusted personnel only.",
            chunk_id="chunk-2",
        ),
        _document(
            "CISA advisory | CVE: CVE-2021-41617\n\n"
            "Remediations:\n- mitigation; s'applique à SIMATIC product >= V3.1.7: "
            "Only build and run applications from trusted sources.",
            chunk_id="chunk-3",
        ),
    ]
    descriptions, remediations = _extract_cisa_cve_facts(documents)
    incomplete_answer = (
        "Les mesures d'atténuation sont de limiter l'accès au shell [S2] "
        "et de n'exécuter que des applications fiables [S3]."
    )
    false_absence_answer = (
        "Description de la vulnérabilité : les sources ne donnent aucune "
        "description de la vulnérabilité [S1].\n\n"
        "Mesures d'atténuation : accès limité au shell [S2] et applications "
        "de sources fiables [S3]."
    )
    question = (
        "Quelle vulnérabilité décrit CVE-2021-41617 et quelles mesures "
        "d'atténuation sont indiquées ?"
    )

    assert not _cve_answer_is_complete(
        incomplete_answer, question, descriptions, remediations
    )
    assert not _cve_answer_is_complete(
        false_absence_answer, question, descriptions, remediations
    )
    fallback = _cve_fallback_answer(question, descriptions, remediations)
    normalized, warnings = _normalize_citations(
        fallback, {"s1": "chunk-1", "s2": "chunk-2", "s3": "chunk-3"}
    )

    assert "Description de la vulnérabilité" in normalized
    assert "OpenSSH before 8.8 allows privilege escalation" in normalized
    assert "Mesures d'atténuation" in normalized
    assert "trusted personnel" in normalized
    assert "trusted sources" in normalized
    assert warnings == []


def test_cisa_vulnerability_summary_alias_and_colon_in_product_version() -> None:
    documents = [
        _document(
            "CISA advisory | CVE: CVE-2026-111594\n\n"
            "Vulnerability Summary: InterSystems IRIS for Health has TLS/SSL "
            "encryption turned off by default, which may enable an attacker "
            "to view transmitted data.\n"
            "Known affected products/versions:\n- InterSystems IRIS for Health: 2026.2.0.221\n"
            "Scores: CVSS 3.1: 8.1 (HIGH)\n"
            "Remediations:\n- mitigation; s'applique à InterSystems IRIS for "
            "Health: 2026.2.0.221: InterSystems recommends users configure "
            "IRIS superserver to require SSL/TLS.",
            chunk_id="inter-systems-chunk-1",
        ),
        _document(
            "CISA advisory | CVE: CVE-2026-111594\n\n"
            "Remediations:\n- mitigation; s'applique à InterSystems IRIS for "
            "Health: 2026.2.0.221: InterSystems documentation explains how "
            "to configure the server to require TLS.",
            chunk_id="inter-systems-chunk-2",
        ),
    ]

    descriptions, remediations = _extract_cisa_cve_facts(documents)

    assert len(descriptions) == 1
    assert "TLS/SSL encryption turned off by default" in descriptions[0].value
    assert len(remediations) == 2
    assert "Health: 2026.2.0.221" in remediations[0].value
    assert "InterSystems recommends users configure" in remediations[0].value
    assert "Health: 2026.2.0.221" in remediations[1].value
    assert "configure the server to require TLS" in remediations[1].value
