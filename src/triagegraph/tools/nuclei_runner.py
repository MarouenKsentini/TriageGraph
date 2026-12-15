"""Scope-checked Nuclei runner.

Returns parsed ``Finding`` objects — never a raw stdout dump. Templates are
restricted to a small allowlist, input URLs must be in scope, and every run has
a hard timeout. Tests inject a fake ``runner`` callable, so no binary or network
is needed offline.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence

from triagegraph.models import Finding
from triagegraph.scope import Scope
from triagegraph.triage.normalise import from_nuclei_jsonl

DEFAULT_TEMPLATE_ALLOWLIST = frozenset(
    {
        "exposed-panels",
        "tech-detect",
        "http-missing-security-headers",
        "ssl-dns-names",
    }
)
TEMPLATE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


class NucleiError(RuntimeError):
    """Raised when Nuclei cannot be run or its template arguments are unsafe."""


def validate_templates(
    templates: Sequence[str] | None,
    allowlist: frozenset[str] = DEFAULT_TEMPLATE_ALLOWLIST,
) -> list[str]:
    chosen = list(DEFAULT_TEMPLATE_ALLOWLIST) if not templates else list(templates)
    for template in chosen:
        if not isinstance(template, str) or not TEMPLATE_NAME.match(template):
            raise NucleiError(f"invalid template name: {template!r}")
        if template not in allowlist:
            raise NucleiError(f"template not in allowlist: {template}")
    return chosen


def run_nuclei(
    target: str,
    scope: Scope | None = None,
    *,
    templates: Sequence[str] | None = None,
    timeout: int = 60,
    allowlist: frozenset[str] = DEFAULT_TEMPLATE_ALLOWLIST,
    runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> list[Finding]:
    if timeout <= 0:
        raise NucleiError("timeout must be positive")
    scope = scope or Scope.from_env()
    checked_target = scope.check(target, resolve_dns=True)
    chosen = validate_templates(templates, allowlist)

    command = ["nuclei", "-u", checked_target, "-jsonl", "-silent", "-nc"]
    for template in chosen:
        command.extend(["-t", template])

    run = runner or subprocess.run
    try:
        completed = run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise NucleiError("nuclei binary not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise NucleiError(f"nuclei timed out after {timeout}s") from exc
    except OSError as exc:
        raise NucleiError(f"failed to launch nuclei: {exc}") from exc

    if getattr(completed, "returncode", 0) not in (0, 1):
        stderr = (getattr(completed, "stderr", "") or "").strip()
        raise NucleiError(f"nuclei exited with {completed.returncode}: {stderr[:400]}")

    stdout = getattr(completed, "stdout", "") or ""
    try:
        findings = from_nuclei_jsonl(stdout)
    except ValueError as exc:
        raise NucleiError(f"nuclei emitted invalid JSONL: {exc}") from exc
    return findings
