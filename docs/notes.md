# Design notes, decisions and limits

## What is built

TriageGraph is an end-to-end deterministic + LLM-verifier triage demo for DAST findings
from deliberately vulnerable local labs (OWASP Juice Shop, DVWA).

Pipeline:

```
ZAP JSON / Nuclei JSONL (or POST /ingest/findings)
    -> triage/normalise.py   unified Finding contracts (models.py)
    -> triage/dedupe.py      fingerprint collapse + root-cause groups
    -> triage/filters.py     rule pack; every drop carries a reason code
    -> agents/graph.py       LangGraph classify -> verify -> (retest once) -> decide
         agents/verifier.py  structured VerifierOutput, fixed permissions, citation check
         rag/store.py        local FAISS retrieval over OWASP Cheat Sheet excerpts
    -> report/view.py        ranked Markdown / HTML / JSON
    -> cyberscan/adapter.py  proposed cyberscan.findings/1 payload
```

## Key decisions

- **Deterministic filters first.** Dedupe and the rule pack run before any model call.
  Config issues and informational findings are decided by rules; only `needs_review`
  findings enter the LangGraph verifier. This keeps the deterministic floor cheap,
  explainable and reproducible (`A1_deterministic`).
- **Soft-404 is explicit and opt-in.** `filters.is_catch_all` is a pure function. The
  offline CLI/eval runs report `soft_404_checked = false` rather than pretending a probe
  happened. The live API scan executor captures random-path baselines with the
  scope-checked probe and passes them to `run_arm`.
- **Scope guard at the tool layer.** `scope.py` enforces scheme (HTTP/S), no userinfo,
  host allowlist (`ALLOWED_HOSTS`), port allowlist (`ALLOWED_PORTS`, default common lab
  ports), blocked metadata/link-local addresses, and optional DNS resolution to defeat
  rebinding. Every redirect destination is re-checked before following.
- **Untrusted output is data.** Finding fields are JSON-encoded and escaped inside
  `<untrusted_target_data>`/`<finding_json>` delimiters. The verifier's tool permissions
  (`FIXED_TOOL_PERMISSIONS = {"probe_http"}`) and scope are fixed in code; nothing the
  model reads can widen them. Model output is validated as `VerifierOutput`; invalid
  output falls back to `needs_review` with confidence 0.
- **Grounded citations only.** `Verifier` retrieves up to three local cheat-sheet chunks
  above a score threshold. Proposed citations are filtered against the retrieved set;
  fabricated citations are discarded. When no hit exceeds the threshold the verdict
  records a refusal note and remediation is withheld.
- **Model factory.** `agents/model_factory.py` defaults to deterministic `StubModel`
  (offline tests and eval gate). `TRIAGEGRAPH_MODEL=gemini` plus `GOOGLE_API_KEY` builds a
  LangChain `ChatGoogleGenerativeAI` adapter (`LLM_MODEL`, default `gemini-3.5-flash`);
  `gemini-2.5-flash` is retired and returns 404. Real-model token/cost numbers are not
  claimed until measured.
- **Local RAG.** The corpus is a small set of local Markdown excerpts in
  `src/triagegraph/rag/corpus/` with OWASP Cheat Sheet URLs. Embeddings are deterministic
  hashed bag-of-words vectors into a FAISS `IndexFlatIP` (dimension 256), so retrieval is
  offline and reproducible. `uv run python -m triagegraph.rag.build_index` writes
  `index/cheatsheets/` (gitignored); `CheatSheetStore.load()` falls back to an in-memory
  build when the index is absent.
- **API jobs in memory.** `api.py` stores jobs in `jobs.py` (no database). Submission
  checks scope synchronously (403) and rejects a second in-flight scan for the same
  target (409). A cancelled or failed job keeps the stage where it died; one job timeout
  is enforced between stages.

## Verification and evaluation

- `uv run pytest -q`: 89 offline tests, ~4 s, no network/Docker/API keys.
- `uv run ruff check .` and `uv run ruff format --check .`: clean.
- `uv run python -m eval.run_eval`: five arms (`A0_raw`, `A1_deterministic`,
  `A2_verifier`, `A3_full`, `B1_single_prompt`) over the hand-labelled golden set in
  `eval/golden/*.yaml` (6 labelled unique findings from the committed ZAP and Nuclei
  fixtures), writes `docs/results.md`. CI runs the A1 gate (precision >= 0.80).

## Limits (honest)

- **Small golden set and fixtures.** 6 labelled findings across two committed fixture
  extracts; no live-scan labels yet.
- **Stub is not an LLM.** The recorded results table is the offline deterministic stub
  result. It proves the harness, schema, grounding and refusal paths, not LLM quality.
  Real Gemini runs need an API key and should be recorded as a separate measured run.
- **Nuclei/HTTP live paths not exercised in CI.** `nuclei_runner` and `http_probe` are
  tested with injected runners/MockTransport; CI does not start Docker labs or call
  Nuclei. A live demo requires Docker Desktop, labs up and `nuclei` on PATH.
- **Proposal, not a known API.** `cyberscan.findings/1` is a proposed payload contract;
  CyberScan's internal schema is not assumed.

## Roadmap

- Run and record a real Gemini evaluation run (tokens, cost, latency, precision/recall)
  with the same golden harness.
- Expand the golden set with live Juice Shop/DVWA scans and add false-positive cases.
- Align the CyberScan adapter field names with the team's actual schema.
- Platform variant (post-PFE): PostgreSQL, JWT/OAuth2 + RBAC, hash-chained audit log,
  segmented Docker networks, Nginx TLS, Vault, Keycloak OIDC.
