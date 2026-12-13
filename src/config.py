import os
from dataclasses import dataclass
from pathlib import Path
import logging
from dotenv import load_dotenv

load_dotenv()  # read .env into environment variables (does nothing if the file is absent)

# Prevent OpenMP runtime conflict between PyTorch and FAISS on Windows
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"

def _configure_hf_offline_mode() -> bool:
    """Configure Hugging Face offline mode before importing HF libraries.
    HF_HUB_OFFLINE is canonical. Honor the legacy TRANSFORMERS_OFFLINE value
    only when the canonical setting is absent, then synchronize both names.
    """
    raw = os.getenv("HF_HUB_OFFLINE")
    if raw is None:
        raw = os.getenv("TRANSFORMERS_OFFLINE", "true")

    normalized = raw.strip().lower()
    if normalized in {"true", "1"}:
        offline = True
    elif normalized in {"false", "0"}:
        offline = False
    else:
        logging.getLogger(__name__).warning(
            "Configuration invalide pour HF_HUB_OFFLINE=%r; mode hors ligne activé.",
            raw,
        )
        offline = True

    value = "1" if offline else "0"
    os.environ["HF_HUB_OFFLINE"] = value
    os.environ["TRANSFORMERS_OFFLINE"] = value
    return offline

HF_HUB_OFFLINE = _configure_hf_offline_mode()

# Prevent httpx / ssl from crashing if SSLKEYLOGFILE points to an inaccessible or permission-denied path
if "SSLKEYLOGFILE" in os.environ:
    try:
        with open(os.environ["SSLKEYLOGFILE"], "a"):
            pass
    except (OSError, PermissionError):
        os.environ.pop("SSLKEYLOGFILE", None)

ROOT = Path(__file__).resolve().parent.parent

def _configured_groq_model() -> str:
    """Return the configured Groq model, falling back to the project default."""
    model = os.getenv("GROQ_MODEL", "").strip()
    return model or "openai/gpt-oss-20b"


def _configured_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
        if value < 1:
            raise ValueError
        return value
    except ValueError:
        logging.getLogger(__name__).warning(
            "Configuration invalide pour %s=%r; valeur par défaut %d utilisée.",
            name,
            raw,
            default,
        )
        return default

@dataclass(frozen=True)  # frozen: settings can't be modified accidentally at runtime
class Settings:
    hf_hub_offline: bool = HF_HUB_OFFLINE
    embedding_model: str = os.getenv("EMBEDDING_MODEL", "BAAI/bge-m3")
    reranker_model: str = os.getenv(
        "RERANKER_MODEL", "BAAI/bge-reranker-v2-m3"
    )
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    groq_model: str = _configured_groq_model()
    langsmith_tracing: bool = (
        os.getenv("LANGSMITH_TRACING", "false").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    langsmith_api_key: str = os.getenv("LANGSMITH_API_KEY", "")
    langsmith_project: str = os.getenv("LANGSMITH_PROJECT", "cyberrag-local")
    langsmith_endpoint: str = os.getenv(
        "LANGSMITH_ENDPOINT", "https://api.smith.langchain.com"
    )
    query_prefix: str = os.getenv("QUERY_PREFIX", "")
    top_k: int = _configured_int("TOP_K", 3)
    candidate_k: int = _configured_int("CANDIDATE_K", 10)
    top_n: int = _configured_int("TOP_N", 5)
    torch_num_threads: int = _configured_int("TORCH_NUM_THREADS", 8)
    torch_num_interop_threads: int = _configured_int("TORCH_NUM_INTEROP_THREADS", 6)
    reranker_batch_size: int = _configured_int("RERANKER_BATCH_SIZE", 32)
    log_level: str = os.getenv("LOG_LEVEL", "INFO").strip().upper()
    artifacts_dir: Path = ROOT / "artifacts"
    kb_path: Path = ROOT / "data" / "knowledge_base" / "sources.jsonl"

    def __post_init__(self) -> None:
        positive_settings = {
            "CANDIDATE_K": self.candidate_k,
            "TOP_N": self.top_n,
            "TORCH_NUM_THREADS": self.torch_num_threads,
            "TORCH_NUM_INTEROP_THREADS": self.torch_num_interop_threads,
            "RERANKER_BATCH_SIZE": self.reranker_batch_size,
        }
        invalid = [name for name, value in positive_settings.items() if value < 1]
        if invalid:
            raise ValueError(
                "Les paramètres doivent être des entiers positifs : "
                + ", ".join(invalid)
            )
        if self.top_n > self.candidate_k:
            raise ValueError("TOP_N doit être inférieur ou égal à CANDIDATE_K.")

settings = Settings()

# LangChain may create a default LangSmith client when automatic tracing is
# enabled. Force payload redaction for those clients as well as our explicit
# client, even if a local environment file contains less restrictive values.
if settings.langsmith_tracing:
    os.environ["LANGSMITH_HIDE_INPUTS"] = "true"
    os.environ["LANGSMITH_HIDE_OUTPUTS"] = "true"
