import numpy as np
from sentence_transformers import SentenceTransformer


class Embedder:
    """One place that knows how to turn text into normalized float32 vectors."""

    def __init__(self, model_name: str, query_prefix: str = "", doc_prefix: str = ""):
        self.model_name = model_name
        self.query_prefix = query_prefix
        self.doc_prefix = doc_prefix
        self.model = SentenceTransformer(model_name)

    def _encode(self, texts: list[str]) -> np.ndarray:
        return self.model.encode(
            texts,
            normalize_embeddings=True,   # unit length -> inner product == cosine similarity
            batch_size=32,
            show_progress_bar=False,
        ).astype("float32")              # FAISS requires float32

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        return self._encode([self.doc_prefix + t for t in texts])

    def embed_query(self, text: str) -> np.ndarray:
        return self._encode([self.query_prefix + text])