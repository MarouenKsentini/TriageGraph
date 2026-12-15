"""Retrieval over the local cheat-sheet index with a similarity threshold.

No hit above the threshold returns an empty list: the verifier must refuse rather
than invent a citation. Citations returned by a model are checked for membership
against the retrieved set before being stored in a verdict.
"""

from __future__ import annotations

import json
from pathlib import Path

import faiss
import numpy as np
from pydantic import BaseModel, Field

from triagegraph.rag.build_index import DIM, Chunk, build_faiss, embed_text, load_corpus, tokenize

DEFAULT_INDEX_DIR = Path("index/cheatsheets")
DEFAULT_THRESHOLD = 0.20


class Hit(BaseModel):
    id: str
    source: str
    citation: str
    title: str
    text: str
    score: float = Field(ge=-1.0, le=1.0)


def _query_vector(query: str, dim: int = DIM) -> np.ndarray:
    # Query terms are usually short; pad with repeated terms to reduce noise.
    return embed_text(query, dim=dim).reshape(1, -1)


class CheatSheetStore:
    def __init__(
        self,
        chunks: list[Chunk],
        index: faiss.Index,
        *,
        dim: int = DIM,
        threshold: float = DEFAULT_THRESHOLD,
    ) -> None:
        self.chunks = chunks
        self.index = index
        self.dim = dim
        self.threshold = threshold

    @classmethod
    def from_corpus(cls, docs_dir: str | Path | None = None, **kwargs) -> CheatSheetStore:
        chunks = load_corpus(docs_dir) if docs_dir else load_corpus()
        return cls(chunks, build_faiss(chunks), **kwargs)

    @classmethod
    def load(cls, index_dir: str | Path = DEFAULT_INDEX_DIR, **kwargs) -> CheatSheetStore:
        directory = Path(index_dir)
        meta_path = directory / "meta.json"
        index_path = directory / "cheatsheets.faiss"
        if not meta_path.exists() or not index_path.exists():
            return cls.from_corpus(**kwargs)
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        chunks = [Chunk(**item) for item in meta["chunks"]]
        index = faiss.read_index(str(index_path))
        return cls(chunks, index, dim=int(meta.get("dim", DIM)), **kwargs)

    def search(
        self,
        query: str,
        *,
        k: int = 3,
        threshold: float | None = None,
    ) -> list[Hit]:
        if not query.strip() or not tokenize(query):
            return []
        min_score = self.threshold if threshold is None else threshold
        top_k = min(max(k, 1), len(self.chunks))
        if top_k == 0:
            return []
        scores, indices = self.index.search(_query_vector(query, self.dim), top_k)
        hits: list[Hit] = []
        for score, idx in zip(scores[0], indices[0], strict=False):
            if idx < 0 or idx >= len(self.chunks):
                continue
            value = float(score)
            if value < min_score:
                continue
            chunk = self.chunks[int(idx)]
            hits.append(
                Hit(
                    id=chunk.id,
                    source=chunk.source,
                    citation=chunk.citation,
                    title=chunk.title,
                    text=chunk.text,
                    score=round(min(max(value, -1.0), 1.0), 4),
                )
            )
        return hits

    def citations(self, query: str, *, k: int = 3, threshold: float | None = None) -> list[str]:
        seen: list[str] = []
        for hit in self.search(query, k=k, threshold=threshold):
            if hit.citation not in seen:
                seen.append(hit.citation)
        return seen


def valid_citations(proposed: list[str], hits: list[Hit]) -> list[str]:
    """Keep only citations that were actually retrieved for this finding."""
    allowed = {hit.citation for hit in hits}
    result: list[str] = []
    for citation in proposed:
        if citation in allowed and citation not in result:
            result.append(citation)
    return result


_default_store: CheatSheetStore | None = None


def default_store() -> CheatSheetStore:
    global _default_store
    if _default_store is None:
        _default_store = CheatSheetStore.load()
    return _default_store


def reset_default_store() -> None:
    global _default_store
    _default_store = None
