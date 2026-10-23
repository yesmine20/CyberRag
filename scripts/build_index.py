from src.config import settings
from src.embedder import Embedder

embedder = Embedder(settings.embedding_model, settings.query_prefix)
embeddings = embedder.embed_documents([c["text"] for c in chunks])
# ... and save the settings used to build the index:
meta = {"model_name": settings.embedding_model, "query_prefix": settings.query_prefix,
        "dim": int(embeddings.shape[1]), "n_chunks": len(chunks)}