"""BGE-M3 embedding adapter configured for query-time vector generation."""

from langchain_huggingface import HuggingFaceEmbeddings

from src.config import settings
from src.rag.runtime import initialize_torch_runtime


def create_embeddings() -> HuggingFaceEmbeddings:
    """Load the configured Sentence Transformers model for LangChain queries.

    The normalization setting must match scripts/build_faiss_index.py, which
    normalizes document embeddings before adding them to IndexFlatIP.
    """
    initialize_torch_runtime()
    return HuggingFaceEmbeddings(
        model_name=settings.embedding_model,
        encode_kwargs={"normalize_embeddings": True},
    )
