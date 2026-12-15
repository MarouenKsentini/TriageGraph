"""Build a small offline FAISS index over local cheat-sheet excerpts.

The embedding is a deterministic hashed bag-of-words vector: no API key, no network,
same text always produces the same vector. This is intentional for the demo/offline
test suite; swapping in a real embedding model is a one-function change.

CLI:
    uv run python -m triagegraph.rag.build_index
    uv run python -m triagegraph.rag.build_index --docs data/cheatsheets --out index/cheatsheets
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

import faiss
import numpy as np

DIM = 256
DEFAULT_DOCS = Path(__file__).parent / "corpus"
DEFAULT_OUT = Path("index/cheatsheets")
TOKEN = re.compile(r"[a-z0-9]+")
SOURCE_LINE = re.compile(r"^\[source\]:\s*(\S+)\s*$")
STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "not",
        "are",
        "was",
        "into",
        "when",
        "only",
        "use",
        "can",
        "may",
        "but",
        "its",
        "their",
        "have",
        "has",
        "than",
        "then",
        "them",
        "they",
        "you",
        "your",
        "should",
        "must",
        "will",
        "would",
        "which",
        "what",
        "also",
        "such",
        "more",
        "most",
        "other",
        "does",
        "been",
        "being",
        "were",
        "over",
        "under",
        "about",
        "after",
        "before",
        "between",
        "during",
    }
)


def _stem(token: str) -> str:
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 4 and token.endswith("es"):
        return token[:-2]
    if len(token) > 3 and token.endswith("s"):
        return token[:-1]
    if len(token) > 5 and token.endswith("ed"):
        return token[:-2]
    if len(token) > 5 and token.endswith("ing"):
        return token[:-3]
    return token


def tokenize(text: str) -> list[str]:
    tokens = []
    for match in TOKEN.findall(text.lower()):
        if len(match) < 2 or match in STOPWORDS:
            continue
        tokens.append(_stem(match))
    return tokens


def embed_text(text: str, dim: int = DIM) -> np.ndarray:
    vec = np.zeros(dim, dtype="float32")
    for token in tokenize(text):
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] & 1 else -1.0
        vec[idx] += sign
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return vec


@dataclass(frozen=True)
class Chunk:
    id: str
    source: str
    citation: str
    title: str
    text: str


def chunk_markdown(text: str, source_name: str) -> list[Chunk]:
    lines = text.splitlines()
    citation = ""
    title = source_name
    filtered: list[str] = []
    for line in lines:
        source_match = SOURCE_LINE.match(line.strip())
        if source_match:
            citation = source_match.group(1)
            continue
        if line.startswith("# ") and title == source_name:
            title = line[2:].strip()
        filtered.append(line)
    if not citation:
        citation = f"local:{source_name}"

    sections: list[tuple[str, list[str]]] = []
    heading = title
    body: list[str] = []
    for line in filtered:
        if line.startswith("## "):
            if any(part.strip() for part in body):
                sections.append((heading, body))
            heading = line[3:].strip()
            body = []
        else:
            body.append(line)
    if any(part.strip() for part in body):
        sections.append((heading, body))
    if not sections:
        sections = [(title, filtered)]

    chunks: list[Chunk] = []
    for index, (section_heading, section_lines) in enumerate(sections, start=1):
        body_text = "\n".join(section_lines).strip()
        content = f"{title}\n{section_heading}\n{body_text}".strip()
        chunks.append(
            Chunk(
                id=f"{source_name}:{index}",
                source=source_name,
                citation=citation,
                title=section_heading,
                text=content,
            )
        )
    return chunks


def load_corpus(docs_dir: str | Path = DEFAULT_DOCS) -> list[Chunk]:
    root = Path(docs_dir)
    if not root.exists():
        raise FileNotFoundError(f"cheat-sheet corpus not found: {root}")
    chunks: list[Chunk] = []
    for path in sorted(root.glob("*.md")):
        chunks.extend(chunk_markdown(path.read_text(encoding="utf-8"), path.name))
    if not chunks:
        raise ValueError(f"no markdown cheat sheets found in {root}")
    return chunks


def build_faiss(chunks: list[Chunk], dim: int = DIM) -> faiss.Index:
    index = faiss.IndexFlatIP(dim)
    if chunks:
        matrix = np.vstack([embed_text(chunk.text, dim=dim) for chunk in chunks]).astype("float32")
        index.add(matrix)
    return index


def build_index(
    docs_dir: str | Path = DEFAULT_DOCS,
    out_dir: str | Path = DEFAULT_OUT,
    *,
    dim: int = DIM,
) -> Path:
    chunks = load_corpus(docs_dir)
    index = build_faiss(chunks, dim=dim)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(out / "cheatsheets.faiss"))
    meta = {
        "dim": dim,
        "chunks": [asdict(chunk) for chunk in chunks],
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the local FAISS cheat-sheet index.")
    parser.add_argument("--docs", type=Path, default=DEFAULT_DOCS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--dim", type=int, default=DIM)
    args = parser.parse_args(argv)
    out = build_index(args.docs, args.out, dim=args.dim)
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    print(f"indexed {len(meta['chunks'])} chunks -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
