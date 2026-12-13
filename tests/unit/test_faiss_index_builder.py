from scripts.build_faiss_index import embedding_texts_to_encode, metadata_record


def test_embedding_texts_to_encode_skips_unchanged_text_and_deduplicates():
    chunks = [
        {"text": "unchanged"},
        {"text": "new text"},
        {"text": "new text"},
        {"text": "changed text"},
    ]

    result = embedding_texts_to_encode(chunks, {"unchanged": object()})

    assert result == ["new text", "changed text"]


def test_metadata_record_carries_product_scope_fields():
    row = metadata_record(7, {
        "chunk_id": "chunk-7",
        "vendor": "Siemens",
        "product": "SIMATIC CPU",
        "component": "sshd (OpenSSH)",
        "remediation_scope": "product_specific",
        "scope_label": "Siemens SIMATIC",
        "cwe_id": "CWE-311",
        "cwe_attribution": "CISA CSAF advisory",
    })

    assert row["vector_id"] == 7
    assert row["vendor"] == "Siemens"
    assert row["product"] == "SIMATIC CPU"
    assert row["component"] == "sshd (OpenSSH)"
    assert row["remediation_scope"] == "product_specific"
    assert row["scope_label"] == "Siemens SIMATIC"
    assert row["cwe_id"] == "CWE-311"
    assert row["cwe_attribution"] == "CISA CSAF advisory"
