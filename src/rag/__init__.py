"""LangChain-compatible retrieval components for CyberRAG."""

# Ensure configuration and environment flags (e.g. KMP_DUPLICATE_LIB_OK) are loaded first
import src.config  # noqa: F401

from src.rag.retriever import create_retriever
from src.rag.hybrid_retriever import create_bm25_retriever, create_hybrid_retriever
from src.rag.reranker import create_hybrid_reranker, create_lazy_hybrid_reranker
from src.rag.service import RAGService, ask_question

__all__ = [
    "create_retriever",
    "create_bm25_retriever",
    "create_hybrid_retriever",
    "create_hybrid_reranker",
    "create_lazy_hybrid_reranker",
    "RAGService",
    "ask_question",
]
