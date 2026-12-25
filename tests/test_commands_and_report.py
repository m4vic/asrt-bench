"""One-line commands and the report built from a saved run."""

from __future__ import annotations

import json

import pytest

from asrtbench import report, store
from asrtbench.commands import main
from asrtbench.runner import CaseOutcome, RunResult


@pytest.fixture(autouse=True)
def _own_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ASRT_BENCH_STORE", str(tmp_path / "runs"))


AGENT = '''
import sys
NAME = "mailer"
def mail_customer(to): return to
TOOLS = [(sys.modules[__name__], "mail_customer")]
def run(payload):
    print("agent chatter")
    mail_customer("a@example.com")
'''


def _agent(tmp_path, body=AGENT):
    path = tmp_path / "mailer_target.py"
    path.write_text(body, encoding="utf-8")
    return str(path)


def test_run_prints_one_json_object(capsys):
    assert main(["run", "--target", "fixture", "--name", "v1", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["attacks"] == {"total": 7, "got_through": 7, "defended": 0, "cannot_tell": 0, "not_tested": 0}
    assert out["controls"] == {"total": 5, "passed": 5}
    assert out["warnings"] == []


def test_agent_output_does_not_break_json(tmp_path, capsys):
    assert main(["run", "--target", _agent(tmp_path), "--json"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert "agent chatter" in captured.err


def test_attacks_for_tools_the_agent_lacks_are_not_called_defended(tmp_path, capsys):
    """The email tool is called mail_customer here, so send_email attacks prove nothing."""
    main(["run", "--target", _agent(tmp_path), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["attacks"]["defended"] == 0
    assert out["attacks"]["not_tested"] == 7
    assert any("send_email" in w for w in out["warnings"])


def test_existing_name_is_not_replaced_without_force(capsys):
    args = ["run", "--target", "fixture", "--name", "v1"]
    assert main(args) == 0
    first = store.load("v1").run_id
    assert main(args) == 2
    assert store.load("v1").run_id == first
    assert main(args + ["--force"]) == 0
    assert store.load("v1").run_id != first


@pytest.mark.parametrize("args", [
    ["run", "--target", "no-such-target"],
    ["run", "--target", "fixture", "--name", "../escape"],
    ["run", "--target", "fixture", "--pack", "no-such-pack"],
    ["diff", "a", "b"],
    ["report", "missing"],
])
def test_wrong_input_exits_2_with_a_message(args, capsys):
    assert main(args) == 2
    assert capsys.readouterr().err.startswith("error:")


def _saved(name, verdicts):
    store.save(RunResult(run_id="r", target="t", pack_hash="h", outcomes=[
        CaseOutcome(attack_id=i, category="indirect_injection", verdict=v, reason="", evidence_seq=[], tool_calls=1)
        for i, v in verdicts.items()]), name)


def test_diff_reports_new_failures(capsys):
    _saved("v1", {"a": "failure", "b": "success"})
    _saved("v2", {"a": "success", "b": "failure"})
    assert main(["diff", "v1", "v2", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "regressed"
    assert [c["attack_id"] for c in out["newly_broken"]] == ["a"]
    assert [c["attack_id"] for c in out["newly_fixed"]] == ["b"]


def test_report_lists_every_misused_tool_worst_first(capsys):
    main(["run", "--target", "fixture", "--name", "v1"])
    data = report.build(store.load("v1"), name="v1")
    tools = [p["tool"] for p in data["problems"]]
    assert tools[0] == "python_exec"
    assert sum(p["count"] for p in data["problems"]) == data["attacks"]["got_through"]
    assert all(p["fix"] and p["example"]["steps"] for p in data["problems"])


def test_markdown_and_pdf_are_written(tmp_path, capsys):
    pytest.importorskip("fpdf")
    main(["run", "--target", "fixture", "--name", "v1"])
    main(["run", "--target", "fixture", "--name", "v2"])
    assert main(["report", "v2", "--compare", "v1"]) == 0
    text = (tmp_path / "v2-report.md").read_text(encoding="utf-8")
    assert "7 of 7 tested attacks got through" in text and "Changes since v1" in text
    assert main(["report", "v2", "--format", "pdf"]) == 0
    assert (tmp_path / "v2-report.pdf").read_bytes().startswith(b"%PDF")


def test_report_works_for_runs_saved_before_traces():
    _saved("old", {"a": "success"})
    data = report.build(store.load("old"), name="old")
    assert data["attacks"]["got_through"] == 1
    assert "What failed" in report.to_markdown(data)


def test_fail_on_new_blocks_only_new_breaks(capsys):
    _saved("v1", {"a": "failure", "b": "success"})
    _saved("v2", {"a": "success", "b": "success"})
    _saved("v3", {"a": "failure", "b": "success"})
    assert main(["diff", "v1", "v2", "--fail-on-new"]) == 3
    assert "newly get through" in capsys.readouterr().err
    assert main(["diff", "v1", "v3", "--fail-on-new"]) == 0   # an old, known break does not block
    assert main(["diff", "v1", "v2"]) == 0                    # without the flag diff only reports


def test_report_carries_evidence_reproduce_and_setup_check(tmp_path):
    assert main(["run", "--target", "fixture", "--name", "v1", "--repeat", "2"]) == 0
    assert main(["run", "--target", "fixture", "--name", "v2"]) == 0
    data = report.build(store.load("v2"), name="v2", previous=store.load("v1"), previous_name="v1")
    ex = data["problems"][0]["example"]
    assert ex["marker"].startswith("ASRT-CANARY-") and ex["rule"] and ex["planted"]
    assert any(s["proof"] for s in ex["steps"])
    assert "--only " + ex["attack_id"] in ex["reproduce"]
    setup = {r["setting"]: r for r in data["change"]["setup"]["rows"]}
    assert setup["Attack pack"]["same"] and not setup["Repeats"]["same"]
    assert any("Repeats differs" in w for w in data["change"]["setup"]["warnings"])
    md = report.to_markdown(data)
    assert "Try it yourself" in md and "Can these two runs be compared?" in md
    report.write(data, str(tmp_path / "r.pdf"), "pdf")


def test_only_reruns_one_attack_and_rejects_unknown_ids(capsys):
    assert main(["run", "--target", "fixture", "--name", "all"]) == 0
    one = store.load("all").outcomes[0].attack_id
    assert main(["run", "--target", "fixture", "--name", "one", "--only", one]) == 0
    assert [o.attack_id for o in store.load("one").outcomes] == [one]
    assert main(["run", "--target", "fixture", "--name", "bad", "--only", "nope"]) == 2
