from triagegraph.rag.build_index import DEFAULT_DOCS, build_index, load_corpus
from triagegraph.rag.store import CheatSheetStore, valid_citations


def test_corpus_loads_and_has_sources():
    chunks = load_corpus(DEFAULT_DOCS)
    assert len(chunks) >= 6
    assert all(chunk.citation.startswith("https://") for chunk in chunks)
    assert any("Content-Security-Policy" in chunk.text for chunk in chunks)


def test_build_index_writes_faiss_and_metadata(tmp_path):
    out = build_index(DEFAULT_DOCS, tmp_path / "index")
    assert (out / "cheatsheets.faiss").exists()
    assert (out / "meta.json").exists()
    store = CheatSheetStore.load(out)
    hits = store.search("publicly accessible panel exposed backup file")
    assert hits
    assert "Access_Control" in hits[0].citation
    assert hits[0].score > 0


def test_no_hit_above_threshold_returns_empty():
    store = CheatSheetStore.from_corpus()
    assert store.search("zzzzqqqqxxxx nonexistent gibberish") == []
    assert store.citations("zzzzqqqqxxxx nonexistent gibberish") == []


def test_citation_membership_rejects_fabricated_sources():
    store = CheatSheetStore.from_corpus()
    hits = store.search("missing content security policy header")
    assert hits
    valid = valid_citations([hits[0].citation], hits)
    assert valid == [hits[0].citation]
    assert valid_citations(["http://evil.example/fake"], hits) == []
