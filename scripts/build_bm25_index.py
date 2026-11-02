"""Build the local BM25S lexical index from validated chunks."""

from src.rag.bm25_store import build_bm25_index


if __name__ == "__main__":
    build_bm25_index()
