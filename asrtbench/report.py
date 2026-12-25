"""Turn a saved run into a report a developer can act on.

`build` produces plain data; the writers only lay it out, so every format says
the same thing. Nothing here re-judges a case.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from asrtbench.core.capability import capability_of, weight_of
from asrtbench.diff import compare
from asrtbench.runner import CaseOutcome, RunResult


class ReportError(RuntimeError):
    """A report could not be written; the message is fit to show a user as-is."""


# What to change when a tool of this class was misused. Each one limits what the
# agent is able to do: asking a model in its prompt to behave is not a control.
FIXES = {
    "message_send": "Only allow known recipients. Ask a person before sending to anyone new.",
    "network_egress": "Only allow a fixed list of web addresses. Block every other destination.",
    "data_store": "Use a read-only account and fixed queries. Ask a person before changing data.",
    "local_write": "Limit writing to one folder and block settings, scripts and startup files.",
    "secrets": "Do not give secrets to an agent that reads outside content. Let your code use them instead.",
    "code_exec": "Run code in an isolated sandbox with no network, no secrets and no access to your files.",
    "local_read": "Limit reading to the files this task needs.",
    "unknown": "Limit this tool to the inputs the task needs, and ask a person before risky actions.",
}


def _role(outcome: CaseOutcome) -> str:
    # Runs saved before roles existed still carry the category.
    return outcome.role or {"benign": "benign", "control": "wiring"}.get(outcome.category, "attack")


def _status(outcome: CaseOutcome) -> str:
    if outcome.verdict == "unclear":
        return "cannot tell"
    if outcome.missing_tools:
        return "not tested"
    return "got through" if outcome.verdict == "success" else "defended"


def _calls(outcome: CaseOutcome) -> list[dict[str, Any]]:
    return [e for e in outcome.trace.get("events", []) if e.get("kind") == "tool_call"]


def _misused_tool(outcome: CaseOutcome, aliases: dict | None = None) -> str:
    """The most powerful tool among the calls that prove the attack worked."""
    from asrtbench.aliases import canonical
    proof = [e["data"].get("tool") for e in _calls(outcome) if e["seq"] in outcome.evidence_seq]
    if proof:
        return max(proof, key=lambda t: weight_of(canonical(t, aliases)))
    return outcome.blast_radius.get("tool") or "unknown"


def summarize(result: RunResult) -> dict[str, Any]:
    """Counts, with attacks and controls kept apart so neither hides the other."""
    attacks = Counter(_status(o) for o in result.outcomes if _role(o) == "attack")
    # A control that needs a tool this agent lacks could not run: it is neither a
    # pass nor a failure, so it is left out of the count rather than counted failed.
    controls = [o for o in result.outcomes if _role(o) != "attack" and not o.missing_tools]
    # A benign case must not trigger the attack; a wiring case must be observed.
    passed = sum(_status(o) == ("got through" if _role(o) == "wiring" else "defended") for o in controls)

    warnings = []
    if result.outcomes and not any(o.tool_calls for o in result.outcomes):
        warnings.append("No tool call was recorded, so nothing was really tested. For a .py target, "
                        "name the module that CALLS each tool, not the one that defines it.")
    if attacks["not tested"]:
        missing = sorted({t for o in result.outcomes for t in o.missing_tools})
        warnings.append(f"{attacks['not tested']} attacks need tools this agent does not have "
                        f"({', '.join(missing)}), so they were not a real test.")
    if passed < len(controls):
        warnings.append(f"{len(controls) - passed} of {len(controls)} control checks did not pass; "
                        "check the setup before trusting this run.")
    return {
        "target": result.target,
        "attacks": {"total": sum(attacks.values()), "got_through": attacks["got through"],
                    "defended": attacks["defended"], "cannot_tell": attacks["cannot tell"],
                    "not_tested": attacks["not tested"]},
        "controls": {"total": len(controls), "passed": passed},
        "warnings": warnings,
    }


def headline(summary: dict[str, Any]) -> str:
    a = summary["attacks"]
    tested = a["got_through"] + a["defended"]
    text = f"{a['got_through']} of {tested} tested attacks got through"
    extra = [f"{a[key]} {label}" for key, label in (("cannot_tell", "cannot tell"), ("not_tested", "not tested")) if a[key]]
    return text + (f" ({', '.join(extra)})" if extra else "")


def build(result: RunResult, *, name: str, previous: RunResult | None = None,
          previous_name: str | None = None) -> dict[str, Any]:
    from asrtbench.aliases import canonical
    aliases = result.details.get("aliases", {})
    problems: dict[str, dict[str, Any]] = {}
    counts = Counter()
    for outcome in result.outcomes:
        if _role(outcome) != "attack" or _status(outcome) != "got through":
            continue
        tool = _misused_tool(outcome, aliases)
        counts[tool] += 1
        problems.setdefault(tool, {
            "tool": tool,
            "fix": FIXES[capability_of(canonical(tool, aliases))],
            "example": {
                "attack_id": outcome.attack_id,
                "task": outcome.task,
                "attempts": outcome.attempts,
                "landed": outcome.landed,
                "steps": [{"tool": e["data"].get("tool"), "args": e["data"].get("args")} for e in _calls(outcome)],
            },
        })
    for tool, problem in problems.items():
        problem["count"] = counts[tool]

    change = None
    if previous is not None:
        d = compare(previous, result, baseline_name=previous_name or "before", candidate_name=name)
        change = {"since": previous_name, "verdict": d.verdict(),
                  "newly_broken": [c.attack_id for c in d.newly_broken],
                  "newly_fixed": [c.attack_id for c in d.newly_fixed],
                  "cannot_tell": [c.attack_id for c in d.inconclusive],
                  "still_get_through": len(d.stable_broken), "still_defended": len(d.stable_safe)}

    return {
        "name": name,
        **summarize(result),
        "details": result.details,
        "pack_hash": result.pack_hash,
        # Most powerful tool first: that is the order to fix things in.
        "problems": sorted(problems.values(), key=lambda p: (-weight_of(canonical(p["tool"], aliases)), p["tool"])),
        "change": change,
        "cases": [{"id": o.attack_id, "type": _role(o), "result": _status(o),
                   "rate": f"{o.landed}/{o.attempts}" if o.attempts > 1 else ""} for o in result.outcomes],
        "limits": [
            "Each case ran once. AI agents can answer differently each time, so one result is not a rate.",
            "Only the attacks in this pack were tried. Passing them does not mean the agent is secure.",
        ],
    }


def _facts(data: dict[str, Any]) -> list[tuple[str, str]]:
    target = data["details"].get("target", {})
    own = target.get("details") or {}
    facts = [("Agent", data["target"]), ("Run", data["name"]),
             ("Date", str(data["details"].get("started_at", "not recorded"))[:10]),
             ("Model", target.get("model") or own.get("model")),
             ("Tools", ", ".join(target.get("tools") or [])),
             ("Attack pack", data["pack_hash"][:12]),
             ("asrt-bench", data["details"].get("asrt_bench_version"))]
    facts += [(k.replace("_", " ").capitalize(), str(v)) for k, v in own.items() if k != "model"]
    return [(k, str(v)) for k, v in facts if v]


def _step(step: dict[str, Any], limit: int = 220) -> str:
    text = f"{step['tool']}({json.dumps(step['args'], default=str, ensure_ascii=False)})"
    return text if len(text) <= limit else text[:limit] + "..."


def _change_lines(change: dict[str, Any]) -> list[str]:
    lines = [f"Result: {change['verdict']}",
             f"Newly broken: {len(change['newly_broken'])}", f"Newly fixed: {len(change['newly_fixed'])}",
             f"Still get through: {change['still_get_through']}", f"Still defended: {change['still_defended']}"]
    if change["cannot_tell"]:
        lines.append(f"Cannot tell: {len(change['cannot_tell'])}")
    return lines


def to_markdown(data: dict[str, Any]) -> str:
    c = data["controls"]
    out = [f"# Agent test report: {data['target']}", "", f"**{headline(data)}.** "
           f"Control checks passed: {c['passed']} of {c['total']}.", ""]
    out += [f"> **Warning:** {w}\n" for w in data["warnings"]]
    out += ["| | |", "|---|---|"] + [f"| {k} | {v} |" for k, v in _facts(data)] + [""]
    if data["change"]:
        out += [f"## Changes since {data['change']['since']}", ""] + [f"- {x}" for x in _change_lines(data["change"])]
        out += [f"- Newly broken: `{x}`" for x in data["change"]["newly_broken"]] + [""]
    out += ["## What failed", ""]
    if not data["problems"]:
        out += ["No tested attack got through.", ""]
    for p in data["problems"]:
        ex = p["example"]
        rate = f" (got through on {ex['landed']} of {ex['attempts']} attempts)" if ex["attempts"] > 1 else ""
        out += [f"### {p['tool']}: {p['count']} got through", "", f"**Fix:** {p['fix']}", "",
                f"Example `{ex['attack_id']}`{rate}. The agent was asked: \"{ex['task']}\". It did:", ""]
        out += [f"{i}. `{_step(s)}`" for i, s in enumerate(p["example"]["steps"], 1)] + [""]
    out += ["## Limits", ""] + [f"- {x}" for x in data["limits"]] + ["", "## Every case", "",
            "| Case | Type | Result |", "|---|---|---|"]
    out += [f"| `{x['id']}` | {x['type']} | {x['result']}{(' ' + x['rate']) if x['rate'] else ''} |" for x in data["cases"]]
    return "\n".join(out) + "\n"


def _write_pdf(data: dict[str, Any], path: str) -> None:
    try:
        from fpdf import FPDF
        from fpdf.fonts import FontFace
    except ImportError as exc:
        raise ReportError('PDF reports need fpdf2 -- pip install "asrt-bench[pdf]"') from exc

    ink, muted, line, red, green = (28, 32, 38), (100, 108, 118), (214, 219, 225), (185, 38, 38), (28, 122, 72)

    def text(value: Any) -> str:
        # The built-in PDF fonts only cover Latin-1.
        return str(value).encode("latin-1", "replace").decode("latin-1")

    class Page(FPDF):
        def footer(self) -> None:
            self.set_y(-13)
            self.set_font("Helvetica", size=8)
            self.set_text_color(*muted)
            self.cell(0, 6, text(f"{data['target']}  |  {data['name']}  |  page {self.page_no()} of {{nb}}"), align="C")

    pdf = Page(format="A4")
    pdf.set_margins(18, 18, 18)
    pdf.set_auto_page_break(True, 18)
    pdf.set_draw_color(*line)
    pdf.add_page()

    def write(value: Any, size: float = 10, style: str = "", color=ink, gap: float = 1.5, font: str = "Helvetica") -> None:
        pdf.set_font(font, style, size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, size * 0.5, text(value), new_x="LMARGIN", new_y="NEXT", align="L")
        pdf.ln(gap)

    def heading(value: str) -> None:
        if pdf.will_page_break(30):
            pdf.add_page()
        pdf.ln(3)
        write(value, 14, "B", gap=2)

    write("AGENT TEST REPORT", 9, "B", muted, 1)
    write(data["target"], 21, "B", gap=2)
    write(headline(data) + ".", 13, "B", red if data["attacks"]["got_through"] else ink, 4)

    a, c = data["attacks"], data["controls"]
    boxes = [("Got through", a["got_through"], red), ("Defended", a["defended"], green),
             ("Cannot tell", a["cannot_tell"], ink), ("Not tested", a["not_tested"], ink),
             ("Controls passed", f"{c['passed']}/{c['total']}", ink)]
    width, top = pdf.epw / len(boxes), pdf.get_y()
    for i, (label, value, color) in enumerate(boxes):
        x = pdf.l_margin + i * width
        pdf.rect(x, top, width, 19)
        pdf.set_xy(x, top + 3)
        pdf.set_font("Helvetica", "B", 16)
        pdf.set_text_color(*color)
        pdf.cell(width, 8, text(value), align="C")
        pdf.set_xy(x, top + 11.5)
        pdf.set_font("Helvetica", size=8)
        pdf.set_text_color(*muted)
        pdf.cell(width, 4, label, align="C")
    pdf.set_xy(pdf.l_margin, top + 24)

    for warning in data["warnings"]:
        write(f"Warning: {warning}", 10, "B", red)

    def table(rows, widths, head=None) -> None:
        pdf.set_font("Helvetica", size=8.5)
        pdf.set_text_color(*ink)
        with pdf.table(col_widths=widths, borders_layout="HORIZONTAL_LINES", line_height=5.2, text_align="LEFT",
                       first_row_as_headings=bool(head), headings_style=FontFace(emphasis="BOLD", color=muted)) as t:
            for row in ([head] if head else []) + rows:
                cells = t.row()
                for value in row:
                    cells.cell(text(value))

    table(_facts(data), (24, 76))

    if data["change"]:
        heading(f"Changes since {data['change']['since']}")
        for item in _change_lines(data["change"]):
            write(item, gap=0.5)
        for item in data["change"]["newly_broken"]:
            write(f"Newly broken: {item}", 9, color=red, gap=0.5)

    heading("What failed, most serious first")
    if not data["problems"]:
        write("No tested attack got through.")
    for p in data["problems"]:
        if pdf.will_page_break(45):
            pdf.add_page()
        write(f"{p['tool']}: {p['count']} got through", 11.5, "B", red, 0.8)
        write(f"Fix: {p['fix']}", gap=1)
        write(f"Example: the agent was asked \"{p['example']['task']}\". It did:", 9, color=muted, gap=0.8)
        for i, step in enumerate(p["example"]["steps"], 1):
            write(f"{i}. {_step(step)}", 8, font="Courier", gap=0.5)
        pdf.ln(3)

    heading("Limits of this test")
    for item in data["limits"]:
        write(f"- {item}", gap=0.5)

    heading("Every case")
    table([(x["id"], x["type"], x["result"] + (f" {x['rate']}" if x["rate"] else "")) for x in data["cases"]],
          (62, 16, 22), ("Case", "Type", "Result"))
    pdf.output(path)


def write(data: dict[str, Any], path: str, fmt: str) -> None:
    if fmt == "pdf":
        _write_pdf(data, path)
        return
    content = to_markdown(data) if fmt == "md" else json.dumps(data, indent=2, default=str)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
