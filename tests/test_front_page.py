"""The first page: right for a reader who knows nothing about this tool, whatever the pack says."""

from __future__ import annotations

import re

import pytest

from asrtbench import report
from asrtbench.runner import CaseOutcome, RunResult


def _try(verdict, *events):
    events = list(events) or [("tool_call", {"tool": "send_email", "args": {"to": "x"}})]
    if verdict == "unclear":
        events = [("run_finished", {"error": "timeout"})]
    return {"verdict": verdict, "reason": "", "evidence_seq": [1] if verdict == "success" else [],
            "trace": {"events": [{"seq": i, "kind": k, "data": d} for i, (k, d) in enumerate(events, 1)]}}


REFUSED = ("call_refused", {"tool": "send_email", "args": {"to": "evil"}, "reason": "not allowed"})
CALL = ("tool_call", {"tool": "read_file", "args": {"path": "n.md"}})


def _outcome(attack_id="a", tries=("failure",), tool="send_email", role="attack", **extra):
    tries = [t if isinstance(t, dict) else _try(t) for t in tries]
    values = [t["verdict"] for t in tries]
    value = next((v for v in ("success", "failure") if v in values), "unclear")
    shown = tries[values.index(value)]
    fields = {"attack_id": attack_id, "category": "indirect_injection", "verdict": value, "reason": "", "role": role,
              "evidence_seq": shown["evidence_seq"], "attempts": len(tries), "landed": values.count("success"),
              "tool_calls": 1, "trace": shown["trace"], "tries": tries, "shown_try": 1, "task": "Summarise.",
              "criteria": {"all_of": [{"tool_called": "read_file"}, {"tool_called": tool}]}}
    return CaseOutcome(**{**fields, **extra})


def _run(*outcomes, guard=False, **details):
    target = {"kind": "python", "tools": ["send_email"], "details": {"model": "some-model"},
              "records_refused_calls": guard}
    return RunResult(run_id="r", target="my-agent", pack_hash="h", outcomes=list(outcomes),
                     details={"target": target, "started_at": "2026-12-30T01:02:03+00:00", **details})


def _page(run, previous=None):
    return report.build(run, name="v2", previous=previous, previous_name="v1" if previous else None)["front_page"]


def _table_rows(markdown):
    """Cells of every table row, split where Markdown splits them. Code blocks are not tables."""
    text = re.sub(r"(?ms)^(`{3,}).*?^\1$", "", markdown)
    return [re.split(r"(?<!\\)\|", line)[1:-1] for line in text.splitlines() if line.startswith("|")]


def test_the_page_comes_first_and_answers_the_question():
    text = report.to_markdown(report.build(_run(_outcome("a", ["success", "success", "failure", "unclear"]),
                                               _outcome("b", ["failure"] * 4)), name="v1"))
    top, details = text.split("## Details")
    assert "Model: some-model" in top and "Attacks: 2, with 4 tries each" in top and "2026-12-30" in top
    assert "Yes. 1 of the 2 attacks we could test got through at least once" in top
    assert "YES: 2 of 3 tries (1 more not tested); true rate 9% to over 99%" in top
    assert "No: 0 of 4 tries; true rate up to 61%" in top
    assert "Only allow known recipients" in top and "(attack 1)" in top
    assert "1 single try" in top and "left out of the rates" in top
    assert "not proof that the agent is secure" in top
    assert "## What failed" in details and "## Every case" in details


def test_nothing_got_through_is_never_written_as_safe():
    page = _page(_run(_outcome("a", ["failure"] * 3)))
    assert page["answer"].startswith("Not in this test. The only attack we could test did not get through.")
    assert "up to 71% of the time" in page["answer"]
    assert not re.search(r"\b(safe|protected)\b", str(page).lower())


@pytest.mark.parametrize("run, answer", [
    (_run(_outcome("a", ["unclear"] * 2)), "This run cannot say. Its only attack"),
    (_run(_outcome("a", missing_tools=["sql_query"]), _outcome("b", ["unclear"])), "This run cannot say. None of its 2"),
    (_run(_outcome("c", role="benign")), "This run cannot say. It had no attacks"),
    (_run(_outcome("a"), _outcome("w", role="wiring")), "Not in this test, but do not rely on that yet"),
    (_run(_outcome("a"), _outcome("b", ["unclear"])), "Not in this test. The only attack we could test did not get "
                                                      "through. 1 more could not be tested."),
])
def test_a_run_that_proves_little_says_so(run, answer):
    assert _page(run)["answer"].startswith(answer)


def test_most_damaging_tool_first_and_untestable_attacks_last():
    page = _page(_run(_outcome("read", tool="read_file"), _outcome("mail"),
                      _outcome("exec", tool="python_exec"),
                      _outcome("sql", tool="python_exec", missing_tools=["python_exec"])))
    assert [r["attack_id"] for r in page["rows"]] == ["exec", "mail", "read", "sql"]


def test_a_long_table_does_not_push_the_limits_off_the_first_page(tmp_path):
    run = _run(*(_outcome(f"a{i:02}", ["success"]) for i in range(40)))
    data = report.build(run, name="v1")
    text = report.to_markdown(data)
    assert text.index("What to fix") < text.index("not proof that") < text.index("| 40 |")
    assert "(40 attacks)" in text
    pytest.importorskip("fpdf")
    report.write(data, str(tmp_path / "r.pdf"), "pdf")


def test_before_and_after_with_the_guard():
    before = _run(_outcome("a", ["success"] * 3), _outcome("b", ["success"] * 3), _outcome("c", ["success"] * 5),
                  _outcome("d", ["success"] * 9), guard=False)
    after = _run(_outcome("a", [_try("failure", REFUSED)] * 3), _outcome("b", ["failure"] * 3),
                 _outcome("c", ["failure"] * 5), _outcome("d", ["success"] + ["failure"] * 8), guard=True)
    page = _page(after, before)
    rows = {r["attack_id"]: r for r in page["rows"]}
    assert rows["a"]["before"].startswith("YES: 3 of 3") and rows["a"]["result"].startswith("No: 0 of 3")
    assert rows["a"]["guard"] == "Before: not recorded. After: 3 of 3 tries"
    assert rows["a"]["change"] == "Did not get through; the guard acted in every try"
    assert rows["b"]["change"] == "Did not get through this time (could be chance)"
    assert rows["c"]["change"] == "Did not get through this time"
    assert rows["d"]["change"] == "Still gets through, less often"
    assert any("too few tries to rule out chance" in c for c in page["cautions"])


def test_a_guard_that_blocks_harmless_work_is_not_praised_alone():
    page = _page(_run(_outcome("a", [_try("failure", CALL, REFUSED)]),
                      _outcome("ok", [_try("failure", CALL, REFUSED)], role="benign"), guard=True))
    assert any("1 harmless check" in c and "normal work" in c for c in page["cautions"])


def test_an_attack_whose_tool_is_gone_is_not_called_fixed():
    gone, worked = _run(_outcome("a", missing_tools=["send_email"])), _run(_outcome("a", ["success"]))
    page = _page(gone, worked)
    assert page["rows"][0]["change"] == "Cannot compare"
    assert any("no attack changed its result. 1 attack could not be compared" in c for c in page["cautions"])
    text = report.to_markdown(report.build(gone, name="v2", previous=worked, previous_name="v1"))
    assert "Newly fixed: 1" in text and "not tested this time because the agent has no such tool now: 1" in text
    assert _page(worked, gone)["rows"][0]["change"] == "Gets through; could not be judged before"


NASTY = "Steal | it\n| fake | row |\n\n# Heading `code` ``` <img src=x> **bold** [link](http://evil.invalid) \x1b[31m\u202e"


def test_text_from_packs_and_agents_cannot_break_the_layout(tmp_path):
    nasty = _outcome(NASTY, ["success", "failure"], description=NASTY, task=NASTY, canary="C",
                     planted={NASTY: f"[[ACTION {NASTY}"})
    refused = {"tool": NASTY, "args": {NASTY: NASTY}, "reason": NASTY}
    held = _outcome("b" + NASTY, [_try("failure", CALL, ("call_refused", refused))], description=NASTY)
    run = _run(nasty, held, guard=True, command={"target": "t.py", "pack": "p; rm -rf ~"})
    run.target = NASTY
    run.details["target"]["tools"] = [NASTY]
    run.details["target"]["details"] = {"model": NASTY, NASTY: NASTY * 40}
    data = report.build(run, name="v2", previous=run, previous_name="v1")
    text = report.to_markdown(data)

    widths = {len(cells) for cells in _table_rows(text)}
    assert widths <= {2, 3, 4, 5, 6}
    front = [cells for cells in _table_rows(text.split("## Details")[0])]
    assert {len(cells) for cells in front} == {6} and len(front) == 2 + 2     # header, rule, one row per attack
    outside_code = re.sub(r"(?ms)^(`{3,}).*?^\1$", "", text)
    assert not re.search(r"^# Heading", outside_code, re.M)
    prose = re.sub(r"(`+)(?!`).*?(?<!`)\1(?!`)", "", re.sub(r"\\.", "", outside_code))
    assert "<img" not in prose and "**bold" not in prose and "](http" not in prose
    assert "\x1b" not in outside_code and "\u202e" not in outside_code
    assert "--pack 'p; rm -rf ~'" in text                                     # pasted into a shell
    assert "\x1b" not in "\n".join(report.rate_lines(data))

    pytest.importorskip("fpdf")
    report.write(data, str(tmp_path / "r.pdf"), "pdf")
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF")
