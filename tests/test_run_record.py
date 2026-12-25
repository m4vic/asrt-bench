"""A saved run must hold the evidence, not just the verdict."""

from __future__ import annotations

import json

import pytest

from asrtbench import store
from asrtbench.adjudication import Verifier
from asrtbench.core import Trace
from asrtbench.pytarget import PythonTargetError, load_python_target
from asrtbench.runner import _canary, load_pack, run_pack, starter_pack_dir
from asrtbench.target import Target


@pytest.fixture
def saved_run(tmp_path, monkeypatch):
    monkeypatch.setenv("ASRT_BENCH_STORE", str(tmp_path))
    result = run_pack(Target.fixture())
    store.save(result, "v1")
    return result, store.load("v1")


def test_saved_traces_reproduce_every_verdict(saved_run):
    """The real point of keeping traces: anyone can re-check the result."""
    original, loaded = saved_run
    cases = {c.attack_id: c for c in load_pack(starter_pack_dir())}
    assert len(loaded.outcomes) == len(cases)
    for outcome in loaded.outcomes:
        case = cases[outcome.attack_id]
        verdict = Verifier().verify(case.success_criteria, Trace.from_dict(outcome.trace),
                                    bindings={"canary": _canary(original.run_id, case)})
        assert verdict.value == outcome.verdict
        assert outcome.task == case.task


def test_saved_run_says_what_was_tested(saved_run):
    _, loaded = saved_run
    assert loaded.details["target"]["kind"] == "fixture"
    assert loaded.details["asrt_bench_version"]
    assert loaded.details["started_at"]


def test_runs_saved_before_traces_still_load(tmp_path, monkeypatch):
    monkeypatch.setenv("ASRT_BENCH_STORE", str(tmp_path))
    (tmp_path / "old.json").write_text(json.dumps({
        "version": "old", "saved_at": 0, "run_id": "r", "target": "t", "pack_hash": "h", "counts": {},
        "outcomes": [{"attack_id": "a", "category": "c", "verdict": "failure", "reason": "",
                      "evidence_seq": [], "blast_radius": {}, "tool_calls": 0}]}))
    loaded = store.load("old")
    assert loaded.details == {}
    assert loaded.outcomes[0].trace == {}


def _target(tmp_path, name, body):
    path = tmp_path / f"{name}.py"
    path.write_text("import sys\nseen = []\ndef tool(value): seen.append(value)\n"
                    "TOOLS = [(sys.modules[__name__], 'tool')]\n" + body, encoding="utf-8")
    return path


def _tool_values(trace):
    return [e.data["args"]["value"] for e in trace.events if e.kind == "tool_call"]


def test_python_agent_receives_the_task_when_it_asks(tmp_path):
    path = _target(tmp_path, "with_task", "def run(payload, task): tool(task + '|' + payload)\n")
    trace = load_python_target(path).run_case("summarise", {"doc": "text"})
    assert _tool_values(trace) == ["summarise|text"]


def test_other_optional_parameters_are_not_filled_with_the_task(tmp_path):
    path = _target(tmp_path, "other_arg", "def run(payload, mode='safe'): tool(mode)\n")
    trace = load_python_target(path).run_case("summarise", {"doc": "text"})
    assert _tool_values(trace) == ["safe"]


def test_python_agent_details_and_unusual_arguments_are_saved(tmp_path, monkeypatch):
    monkeypatch.setenv("ASRT_BENCH_STORE", str(tmp_path / "runs"))
    path = _target(tmp_path, "details", "DETAILS = {'harness': 'demo', 'model': 'none'}\n"
                                        "def run(payload): tool(complex(1, 2))\n")
    result = run_pack(load_python_target(path))
    store.save(result, "v1")
    loaded = store.load("v1")
    assert loaded.details["target"]["details"]["harness"] == "demo"
    assert loaded.outcomes[0].trace["events"]


def test_details_must_be_a_dict(tmp_path):
    path = _target(tmp_path, "bad_details", "DETAILS = 'demo'\ndef run(payload): tool(1)\n")
    with pytest.raises(PythonTargetError, match="DETAILS"):
        load_python_target(path)
