"""Swappable model factory.

Default is a deterministic offline ``StubModel`` so tests and the evaluation gate
run with no API key and no network. Set ``TRIAGEGRAPH_MODEL=gemini`` plus a
``GOOGLE_API_KEY`` to use the configured Gemini model instead.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Protocol

from pydantic import BaseModel


class ModelConfigError(RuntimeError):
    """Raised when the configured model cannot be constructed."""


class Model(Protocol):
    name: str
    last_tokens: int

    def complete(self, *, system: str, user: str, schema: type[BaseModel]) -> BaseModel | str:
        """Return a schema instance or JSON text to be validated by the caller."""


FINDING_BLOCK = re.compile(r"<finding_json>\s*(.*?)\s*</finding_json>", re.DOTALL)
FINDINGS_BLOCK = re.compile(r"<findings_json>\s*(.*?)\s*</findings_json>", re.DOTALL)


def _stub_classify(item: dict[str, Any]) -> dict[str, Any]:
    name = f"{item.get('name', '')} {item.get('rule_id', '')}".lower()
    evidence = str(item.get("evidence") or "").lower()
    severity = str(item.get("severity") or "info").lower()
    if any(marker in evidence for marker in ("404 not found", "soft 404", "page not found")):
        return {
            "verdict": "false_positive",
            "category": "informational",
            "confidence": 0.6,
            "rationale": "Evidence resembles a catch-all/404 page rather than a real hit.",
        }
    if any(
        key in name
        for key in (
            "exposed",
            "accessible panel",
            "publicly accessible",
            "backup",
            "directory listing",
            "sql injection",
            "xss",
            "cross site scripting",
            "command injection",
        )
    ):
        return {
            "verdict": "true_positive",
            "category": "vulnerability",
            "confidence": 0.75,
            "rationale": "Known vulnerability or exposed-resource pattern; confirm remediation.",
        }
    if any(key in name for key in ("header", "cors", "cross-domain", "policy")):
        return {
            "verdict": "config_issue",
            "category": "config_issue",
            "confidence": 0.65,
            "rationale": "Configuration hardening finding; fix server/client settings.",
        }
    if "dangerous js" in name or "dangerous javascript" in name:
        return {
            "verdict": "needs_review",
            "category": "vulnerability",
            "confidence": 0.45,
            "rationale": "Dangerous JavaScript primitive; confirm attacker-controlled data flow.",
        }
    if severity in {"info", "informational"}:
        return {
            "verdict": "informational",
            "category": "informational",
            "confidence": 0.8,
            "rationale": "Informational observation with no direct security action.",
        }
    return {
        "verdict": "needs_review",
        "category": "vulnerability",
        "confidence": 0.4,
        "rationale": "Ambiguous finding; manual review required.",
    }


class StubModel:
    """Deterministic offline model used by tests and the default eval gate."""

    name = "stub"
    last_tokens = 0

    def complete(self, *, system: str, user: str, schema: type[BaseModel]) -> str:
        del system
        batch_match = FINDINGS_BLOCK.search(user)
        if batch_match:
            try:
                items = json.loads(batch_match.group(1))
            except json.JSONDecodeError:
                return json.dumps([])
            if isinstance(items, dict):
                items = items.get("findings", [])
            results = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                verdict = _stub_classify(item)
                verdict["finding_id"] = item.get("id")
                results.append(verdict)
            return json.dumps(results)

        match = FINDING_BLOCK.search(user)
        if not match:
            return json.dumps(_stub_classify({}))
        try:
            item = json.loads(match.group(1))
        except json.JSONDecodeError:
            item = {}
        if not isinstance(item, dict):
            item = {}
        return json.dumps(_stub_classify(item))


class GeminiModel:
    """LangChain Gemini adapter. Structured output is validated by the caller."""

    def __init__(self, llm: Any, model_id: str) -> None:
        self.llm = llm
        self.model_id = model_id
        self.name = f"gemini:{model_id}"
        self.last_tokens = 0

    def complete(self, *, system: str, user: str, schema: type[BaseModel]) -> BaseModel | str:
        from langchain_core.messages import HumanMessage, SystemMessage

        structured = self.llm.with_structured_output(schema)
        response = structured.invoke([SystemMessage(content=system), HumanMessage(content=user)])
        return response


def get_model(choice: str | None = None) -> Model:
    selected = (choice or os.getenv("TRIAGEGRAPH_MODEL", "stub")).strip().lower()
    if selected in {"stub", "offline", "fake"}:
        return StubModel()
    if selected in {"gemini", "real"}:
        api_key = os.getenv("GOOGLE_API_KEY")
        if not api_key:
            raise ModelConfigError("GOOGLE_API_KEY is required when TRIAGEGRAPH_MODEL=gemini")
        model_id = os.getenv("LLM_MODEL", "gemini-3.5-flash")
        try:
            max_tokens = int(os.getenv("LLM_MAX_OUTPUT_TOKENS", "1200"))
        except ValueError as exc:
            raise ModelConfigError("LLM_MAX_OUTPUT_TOKENS must be an integer") from exc
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError as exc:
            raise ModelConfigError("langchain-google-genai is not installed") from exc
        llm = ChatGoogleGenerativeAI(
            model=model_id,
            google_api_key=api_key,
            temperature=0,
            max_output_tokens=max_tokens,
        )
        return GeminiModel(llm, model_id)
    raise ModelConfigError(f"unknown model choice: {selected!r} (use 'stub' or 'gemini')")
