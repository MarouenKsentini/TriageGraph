from triagegraph.scope import Scope
from triagegraph.tools import mcp_server, nuclei_runner


def test_server_exposes_exactly_two_tools():
    assert mcp_server.tool_names() == {"run_nuclei", "probe_http"}


def test_mcp_tools_reject_out_of_scope_inputs():
    server = mcp_server.create_server(Scope.from_values("localhost", "3300"))
    run_tool = mcp_server.tool_function("run_nuclei", server)
    probe_tool = mcp_server.tool_function("probe_http", server)

    denied_scan = run_tool("http://evil.example/")
    assert denied_scan["ok"] is False
    assert "allowlist" in denied_scan["error"]

    denied_probe = probe_tool("file:///etc/passwd")
    assert denied_probe["ok"] is False


def test_mcp_run_nuclei_returns_structured_findings(monkeypatch):
    server = mcp_server.create_server(Scope.from_values("localhost", "3300"))
    run_tool = mcp_server.tool_function("run_nuclei", server)

    def fake_run(target, scope, **kwargs):
        from pathlib import Path

        from triagegraph.triage.normalise import from_nuclei_jsonl

        fixture = Path(__file__).parent / "fixtures" / "nuclei_extract.jsonl"
        return from_nuclei_jsonl(fixture.read_text(encoding="utf-8"))

    monkeypatch.setattr(nuclei_runner, "run_nuclei", fake_run)
    result = run_tool("http://localhost:3300", templates=["exposed-panels"])
    assert result["ok"] is True
    assert result["findings"][0]["rule_id"] == "exposed-panels"
