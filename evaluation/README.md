# CyberRAG retrieval evaluation set

`retrieval_golden.jsonl` is the original three-case pilot. `retrieval_golden_v2.jsonl` and `retrieval_golden_v2_1.jsonl` are preserved historical sets. `retrieval_golden_v3.jsonl` is the current 25-case set: it retains the 15 v2.1 cases and adds 10 questions generated locally, then checked against their source chunks. The generated questions are synthetic. They are useful for controlled retrieval checks, but do not represent real user-query distribution.

Each JSONL record contains a stable case ID, scenario type, query, relevant expected chunk IDs, primary evidence chunk IDs, any expected identifier, and a note explaining the annotation. The 10 new synthetic cases also retain `ground_truth` answers for a later answer-quality evaluation. These are evaluation data, not knowledge-base content; never send them through collection, chunking, embedding, or indexing.

The 25-case set is exploratory, not statistically representative. It reflects the current corpus, which is especially rich in authentication-attack material. All v3 expected chunk IDs were checked against local chunks, and the 10 new questions and answers were checked against their source text. This is not the same as validation by an independent CTI expert or evidence of real user behavior. Out-of-scope questions are deferred because the current schema requires at least one relevant chunk. Evaluate abstention after the application has an explicit no-answer policy.


The evaluator reports Recall@k, Precision@k, MRR@k, nDCG@k, and hit rate at k=1,3,5. Keep the evaluation file, cutoffs, corpus revision, and index revision fixed when comparing retrieval approaches.

## Run the dense baseline

From the repository root, with the project virtual environment:

```powershell
.\.venv\Scripts\python.exe -m scripts.evaluate_retrieval --evaluation-file evaluation\retrieval_golden_v3.jsonl --retriever dense --output evaluation\results\dense-v3.json
```

## Build and run hybrid retrieval

Install the pinned BM25S and LangChain Classic dependencies, then build the lexical index from the existing chunks:

```powershell
.\.venv\Scripts\python.exe -m pip install bm25s==0.3.16
.\.venv\Scripts\python.exe -m pip install langchain-classic==1.0.8
.\.venv\Scripts\python.exe -m scripts.build_bm25_index
```

Evaluate the exact same 25 queries with the dense and lexical candidate lists fused by LangChain Classic's `EnsembleRetriever`, which uses weighted Reciprocal Rank Fusion (RRF):

```powershell
.\.venv\Scripts\python.exe -m scripts.evaluate_retrieval --evaluation-file evaluation\retrieval_golden_v3.jsonl --retriever hybrid --candidate-k 50 --output evaluation\results\hybrid-v3.json
```

To evaluate lexical BM25 on its own (without BGE, FAISS, or RRF), run:

```powershell
.\.venv\Scripts\python.exe -m scripts.evaluate_retrieval --evaluation-file evaluation\retrieval_golden_v3.jsonl --retriever bm25 --output evaluation\results\bm25-v3.json
```

The three reports (`dense-v3.json`, `bm25-v3.json`, and `hybrid-v3.json`) should use the same v3 dataset and cutoffs. The BM25 index must be rebuilt after a tokenizer change so both indexed chunks and incoming queries use the same stateless tokenization.

RRF combines ranks rather than adding the raw FAISS cosine and BM25 scores, which have different scales. LangChain `EnsembleRetriever` is configured with equal weights `[0.5, 0.5]`, `c=60`, and `id_key="chunk_id"`; the custom CyberRAG retriever delegates the fusion sort to its `weighted_reciprocal_rank` method and limits the returned list to the requested top-k. The report includes per-result component ranks and scores plus the final fusion rank; the LangChain component does not expose its internal fused numeric score. The lexical index starts with Lucene-style BM25 `k1=1.2`, `b=0.75`; these are explicit initial settings, not tuned values. `candidate-k=50` is an initial comparison setting and must stay fixed for the first comparison.

The BM25 index is stored locally under `artifacts/cti_bm25/` and is ignored by Git, like the FAISS artifacts. Its loader checks the SHA-256 fingerprint and chunk order to prevent silently using a stale index. Rebuild it after chunks change. Adding BM25 does not require recalculating the existing BGE embeddings or rebuilding FAISS.

## Generate draft questions

The script `scripts.generate_eval_candidates` uses a local Ollama model to propose questions and expected answers from selected chunks. Its output is a **draft candidate file**, not an approved evaluation set. Review every candidate against its source before adding it to a versioned golden file. The candidate file is Git-ignored. Local generation requires no cloud API key or per-request cloud fee.

```powershell
ollama pull qwen3.5:4b
ollama run qwen3.5:4b
```

In a second PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m scripts.generate_eval_candidates --limit 20
```

The selector rotates across source types and uses seed 42 by default, so the same corpus produces the same selected chunks. `--limit` is required to prevent accidental full-corpus generation. Use `--seed` for a different reproducible sample. Human review remains necessary because generated questions and answers can contain errors.
