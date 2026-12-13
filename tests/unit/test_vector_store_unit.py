
"""Unit tests for FAISS artifact loading and validation."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import src.rag.vector_store as vector_store

METRIC_INNER_PRODUCT = 0
METRIC_L2 = 1


class FakeFaissIndex:
    def __init__(
        self,
        dimension=2,
        vector_count=2,
        metric_type=None,
    ):
        self.d = dimension
        self.ntotal = vector_count
        self.metric_type = (
            METRIC_INNER_PRODUCT
            if metric_type is None
            else metric_type
        )


@pytest.fixture
def artifacts(tmp_path, monkeypatch):
    """Create isolated FAISS artifacts for each test."""

    index_path = tmp_path / "index.faiss"
    metadata_path = tmp_path / "metadata.jsonl"
    manifest_path = tmp_path / "manifest.json"

    index_path.write_bytes(b"fake index")

    manifest = {
        "embedding_model": vector_store.settings.embedding_model,
        "index_type": "IndexFlatIP",
        "dimension": 2,
        "vector_count": 2,
    }

    metadata = [
        {
            "vector_id": 0,
            "chunk_id": "chunk-0",
            "text": "First CTI document",
            "source": "MITRE",
        },
        {
            "vector_id": 1,
            "chunk_id": "chunk-1",
            "text": "Second CTI document",
            "source": "OWASP",
        },
    ]

    def write_manifest(data):
        manifest_path.write_text(
            json.dumps(data),
            encoding="utf-8",
        )

    def write_metadata(rows):
        metadata_path.write_text(
            "".join(json.dumps(row) + "\n" for row in rows),
            encoding="utf-8",
        )

    write_manifest(manifest)
    write_metadata(metadata)

    monkeypatch.setattr(vector_store, "INDEX_PATH", index_path)
    monkeypatch.setattr(vector_store, "METADATA_PATH", metadata_path)
    monkeypatch.setattr(vector_store, "MANIFEST_PATH", manifest_path)

    fake_index = FakeFaissIndex()

    read_index = Mock(return_value=fake_index)
    monkeypatch.setattr(
        vector_store,
        "_load_faiss_module",
        lambda: SimpleNamespace(
            METRIC_INNER_PRODUCT=METRIC_INNER_PRODUCT,
            METRIC_L2=METRIC_L2,
            read_index=read_index,
        ),
    )

    return SimpleNamespace(
        index_path=index_path,
        metadata_path=metadata_path,
        manifest_path=manifest_path,
        manifest=manifest,
        metadata=metadata,
        fake_index=fake_index,
        read_index=read_index,
        write_manifest=write_manifest,
        write_metadata=write_metadata,
    )


def test_load_faiss_index_returns_validated_artifacts(artifacts):
    result = vector_store.load_faiss_index()

    assert result.index is artifacts.fake_index
    assert len(result.documents_by_vector_id) == 2

    document_0 = result.documents_by_vector_id[0]
    document_1 = result.documents_by_vector_id[1]

    assert document_0.page_content == "First CTI document"
    assert document_0.metadata["chunk_id"] == "chunk-0"
    assert document_0.metadata["source"] == "MITRE"

    assert document_1.page_content == "Second CTI document"
    assert document_1.metadata["source"] == "OWASP"

    artifacts.read_index.assert_called_once_with(
        str(artifacts.index_path)
    )


@pytest.mark.parametrize(
    "missing_artifact",
    ["index_path", "metadata_path", "manifest_path"],
)
def test_load_faiss_index_rejects_missing_artifacts(
    artifacts,
    missing_artifact,
):
    path = getattr(artifacts, missing_artifact)
    path.unlink()

    with pytest.raises(FileNotFoundError, match="Artefact FAISS manquant"):
        vector_store.load_faiss_index()


def test_read_manifest_rejects_invalid_json(artifacts):
    artifacts.manifest_path.write_text(
        "{invalid json",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Impossible de lire le manifeste"):
        vector_store._read_manifest(artifacts.manifest_path)


def test_read_manifest_rejects_non_object_json(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(["invalid", "manifest"]), encoding="utf-8")

    with pytest.raises(ValueError, match="objet JSON"):
        vector_store._read_manifest(path)


def test_read_documents_rejects_invalid_json_line(artifacts):
    artifacts.metadata_path.write_text(
        '{"vector_id": 0, invalid}\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="JSON invalide"):
        vector_store._read_documents(artifacts.metadata_path)


def test_read_documents_rejects_non_object_row(artifacts):
    artifacts.metadata_path.write_text(
        json.dumps(["invalid row"]) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="objet attendu"):
        vector_store._read_documents(artifacts.metadata_path)


@pytest.mark.parametrize(
    "vector_id",
    [-1, True, "0", 1.5, None],
)
def test_read_documents_rejects_invalid_vector_id(
    artifacts,
    vector_id,
):
    row = {
        "vector_id": vector_id,
        "chunk_id": "chunk-0",
        "text": "Some text",
    }
    artifacts.write_metadata([row])

    with pytest.raises(ValueError, match="vector_id invalide"):
        vector_store._read_documents(artifacts.metadata_path)


def test_read_documents_rejects_duplicate_vector_ids(artifacts):
    rows = [
        {"vector_id": 0, "chunk_id": "A", "text": "First"},
        {"vector_id": 0, "chunk_id": "B", "text": "Second"},
    ]
    artifacts.write_metadata(rows)

    with pytest.raises(ValueError, match="vector_id dupliqué"):
        vector_store._read_documents(artifacts.metadata_path)


@pytest.mark.parametrize(
    "chunk_id",
    ["", "   ", None, 123],
)
def test_read_documents_rejects_invalid_chunk_id(
    artifacts,
    chunk_id,
):
    row = {
        "vector_id": 0,
        "chunk_id": chunk_id,
        "text": "Some text",
    }
    artifacts.write_metadata([row])

    with pytest.raises(ValueError, match="chunk_id absent"):
        vector_store._read_documents(artifacts.metadata_path)


def test_read_documents_rejects_duplicate_chunk_ids(artifacts):
    rows = [
        {"vector_id": 0, "chunk_id": "duplicate", "text": "First"},
        {"vector_id": 1, "chunk_id": "duplicate", "text": "Second"},
    ]
    artifacts.write_metadata(rows)

    with pytest.raises(ValueError, match="chunk_id dupliqué"):
        vector_store._read_documents(artifacts.metadata_path)


@pytest.mark.parametrize(
    "text",
    ["", "   ", None, 123],
)
def test_read_documents_rejects_empty_or_invalid_text(
    artifacts,
    text,
):
    row = {
        "vector_id": 0,
        "chunk_id": "chunk-0",
        "text": text,
    }
    artifacts.write_metadata([row])

    with pytest.raises(ValueError, match="Texte vide"):
        vector_store._read_documents(artifacts.metadata_path)


def test_load_faiss_index_rejects_embedding_model_mismatch(artifacts):
    manifest = dict(artifacts.manifest)
    manifest["embedding_model"] = "different/embedding-model"
    artifacts.write_manifest(manifest)

    with pytest.raises(ValueError, match="modèle configuré"):
        vector_store.load_faiss_index()

    artifacts.read_index.assert_not_called()


def test_load_faiss_index_rejects_unsupported_index_type(artifacts):
    manifest = dict(artifacts.manifest)
    manifest["index_type"] = "IndexFlatL2"
    artifacts.write_manifest(manifest)

    with pytest.raises(ValueError, match="Type d'index non pris en charge"):
        vector_store.load_faiss_index()

    artifacts.read_index.assert_not_called()


def test_load_faiss_index_rejects_wrong_metric(artifacts, monkeypatch):
    wrong_metric = FakeFaissIndex(
        metric_type=METRIC_L2
    )
    monkeypatch.setattr(
        vector_store,
        "_load_faiss_module",
        lambda: SimpleNamespace(
            METRIC_INNER_PRODUCT=METRIC_INNER_PRODUCT,
            METRIC_L2=METRIC_L2,
            read_index=Mock(return_value=wrong_metric),
        ),
    )

    with pytest.raises(ValueError, match="produit scalaire"):
        vector_store.load_faiss_index()


def test_load_faiss_index_rejects_dimension_mismatch(artifacts, monkeypatch):
    wrong_dimension = FakeFaissIndex(dimension=3)
    monkeypatch.setattr(
        vector_store,
        "_load_faiss_module",
        lambda: SimpleNamespace(
            METRIC_INNER_PRODUCT=METRIC_INNER_PRODUCT,
            read_index=Mock(return_value=wrong_dimension),
        ),
    )

    with pytest.raises(ValueError, match="Dimension FAISS incohérente"):
        vector_store.load_faiss_index()


def test_load_faiss_index_rejects_vector_count_mismatch(
    artifacts,
    monkeypatch,
):
    wrong_count = FakeFaissIndex(vector_count=3)
    monkeypatch.setattr(
        vector_store,
        "_load_faiss_module",
        lambda: SimpleNamespace(
            METRIC_INNER_PRODUCT=METRIC_INNER_PRODUCT,
            read_index=Mock(return_value=wrong_count),
        ),
    )

    with pytest.raises(ValueError, match="Nombre de vecteurs incohérent"):
        vector_store.load_faiss_index()


def test_load_faiss_index_rejects_metadata_count_mismatch(artifacts):
    artifacts.write_metadata(artifacts.metadata[:1])

    with pytest.raises(ValueError, match="Nombre de métadonnées incohérent"):
        vector_store.load_faiss_index()


def test_load_faiss_index_rejects_unexpected_vector_ids(artifacts):
    rows = [
        {"vector_id": 0, "chunk_id": "chunk-0", "text": "First"},
        {"vector_id": 2, "chunk_id": "chunk-2", "text": "Second"},
    ]
    artifacts.write_metadata(rows)

    with pytest.raises(ValueError, match="vector_id ne correspondent pas"):
        vector_store.load_faiss_index()
