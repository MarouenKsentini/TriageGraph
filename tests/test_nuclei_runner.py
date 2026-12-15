import subprocess
from pathlib import Path

import pytest

from triagegraph.scope import Scope, ScopeError
from triagegraph.tools.nuclei_runner import (
    NucleiError,
    run_nuclei,
    validate_templates,
)

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_extract.jsonl"


def make_scope() -> Scope:
    return Scope.from_values("localhost", "3300,8000,8800")


def fake_stdout() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def test_runner_returns_parsed_findings_and_passes_hard_timeout():
    captured = {}

    def runner(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, stdout=fake_stdout(), stderr="")

    findings = run_nuclei(
        "http://localhost:3300",
        make_scope(),
        templates=["exposed-panels"],
        timeout=12,
        runner=runner,
    )
    assert len(findings) == 2
    assert findings[0].scanner == "nuclei"
    assert findings[0].rule_id == "exposed-panels"
    assert captured["kwargs"]["timeout"] == 12
    assert "-jsonl" in captured["command"]
    assert "http://localhost:3300" in captured["command"]
    assert captured["command"].count("-t") == 1


def test_runner_rejects_out_of_scope_target():
    with pytest.raises(ScopeError):
        run_nuclei("http://evil.example/", make_scope(), runner=lambda *a, **k: None)


def test_runner_rejects_template_outside_allowlist_or_bad_name():
    with pytest.raises(NucleiError):
        validate_templates(["not-allowed-template"])
    with pytest.raises(NucleiError):
        validate_templates(["../etc/passwd"])
    with pytest.raises(NucleiError):
        validate_templates(["UPPER"])


def test_runner_maps_timeout_missing_binary_and_bad_exit():
    def timeout_runner(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    with pytest.raises(NucleiError, match="timed out"):
        run_nuclei("http://localhost:3300", make_scope(), runner=timeout_runner)

    def missing_runner(command, **kwargs):
        raise FileNotFoundError("nuclei")

    with pytest.raises(NucleiError, match="not found"):
        run_nuclei("http://localhost:3300", make_scope(), runner=missing_runner)

    def failing_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 2, stdout="", stderr="boom")

    with pytest.raises(NucleiError, match="exited with 2"):
        run_nuclei("http://localhost:3300", make_scope(), runner=failing_runner)
