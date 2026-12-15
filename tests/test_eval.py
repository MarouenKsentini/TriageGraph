from pathlib import Path

from eval.metrics import binary_scores, confusion, scores_from_confusion
from eval.run_eval import evaluate_arm, load_cases, main

FIXTURES = Path(__file__).parent / "fixtures"


def test_confusion_and_scores_on_toy_matrix():
    counts = confusion([True, True, False, False], [True, False, True, False])
    assert counts == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    scores = scores_from_confusion(counts)
    assert scores == {"precision": 0.5, "recall": 0.5, "f1": 0.5}
    assert binary_scores([], []) == {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }


def test_golden_cases_load_and_cover_fixtures():
    cases = load_cases()
    assert len(cases) == 2
    total = sum(len(case.labels) for case in cases)
    assert total == 6
    for case in cases:
        assert case.artifact.exists()


def test_all_five_arms_run_and_are_scored():
    cases = load_cases()
    for arm in ["A0_raw", "A1_deterministic", "A2_verifier", "A3_full", "B1_single_prompt"]:
        result = evaluate_arm(arm, cases, runs=1)
        assert result["labelled"] == 6
        assert 0.0 <= result["precision"] <= 1.0
        assert 0.0 <= result["recall"] <= 1.0
        assert result["kept"] >= 0
        assert result["latency_p50_ms"] >= 0
        if arm in {"A1_deterministic", "A2_verifier", "A3_full"}:
            assert result["precision"] == 1.0
            assert result["recall"] == 1.0
        if arm == "A0_raw":
            assert result["precision"] < 0.8
        if arm == "A3_full":
            assert result["model_calls"] >= 1
            assert result["tokens"] == 0


def test_eval_cli_gate_pass_fail_and_no_write(tmp_path, capsys):
    out = tmp_path / "results.md"
    code = main(
        [
            "--arm",
            "A1_deterministic",
            "--runs",
            "1",
            "--gate",
            "0.80",
            "--out",
            str(out),
            "--no-write",
        ]
    )
    assert code == 0
    assert not out.exists()
    assert "GATE OK" in capsys.readouterr().out

    code = main(["--arm", "A1_deterministic", "--runs", "1", "--gate", "1.01", "--no-write"])
    assert code == 1
    assert "GATE FAILED" in capsys.readouterr().out
