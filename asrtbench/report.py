"""Turn a saved run into a report a developer can act on.

`build` produces plain data; the writers only lay it out, so every format says
the same thing. Nothing here re-judges a case.
"""

from __future__ import annotations

import json
import re
import shlex
from collections import Counter
from typing import Any

from asrtbench.aliases import canonical
from asrtbench.core.capability import capability_of, weight_of
from asrtbench.diff import compare, role_of as _role
from asrtbench.rates import Rate, count_tries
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


def one_line(value: Any, limit: int = 400) -> str:
    """Text from a pack or an agent as one short, printable line. Newlines and hidden
    control characters could otherwise break a table or rewrite a terminal."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return text if len(text) <= limit else text[:limit - 3].rstrip() + "..."


def _status(outcome: CaseOutcome) -> str:
    if outcome.verdict == "unclear":
        return "cannot tell"
    if outcome.missing_tools:
        return "not tested"
    return "got through" if outcome.verdict == "success" else "defended"


def _events(trace: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [e for e in trace.get("events", []) if e.get("kind") == kind]


def _calls(outcome: CaseOutcome) -> list[dict[str, Any]]:
    return _events(outcome.trace, "tool_call")


def _traces(outcome: CaseOutcome) -> list[dict[str, Any]]:
    """The recording of every try. Runs saved by older versions kept only one."""
    return [t["trace"] for t in outcome.tries] or [outcome.trace]


def watches_guard(result: RunResult) -> bool:
    """Did the target declare BLOCKED? If not, a report must not mention guards at all."""
    return bool((result.details.get("target") or {}).get("records_refused_calls"))


def _ran_anyway(refused: dict[str, Any], trace: dict[str, Any], aliases: dict) -> bool:
    """Did the call a guard says it refused also reach the tool in the same try?

    That happens when the guard only logs, or sits inside the tool function. A guard
    must not get credit for stopping a call that ran.
    """
    tool, args = canonical(refused["data"].get("tool"), aliases), refused["data"].get("args")

    def same_tool(kind: str) -> list[dict[str, Any]]:
        return [e for e in _events(trace, kind) if tool and canonical(e["data"].get("tool"), aliases) == tool]

    calls = same_tool("tool_call")
    if isinstance(args, dict) and args:
        # Compared as text, because arguments can be objects with their own idea of "==".
        for call in calls:
            ran = call["data"].get("args") or {}
            if all(key in ran and repr(ran[key]) == repr(value) for key, value in args.items()):
                return True
    # Refused while that same tool was running: the guard sits inside the tool.
    started = sum(e["seq"] < refused["seq"] for e in calls)
    ended = sum(e["seq"] < refused["seq"] for e in same_tool("tool_result"))
    return started > ended


def guard_tries(outcome: CaseOutcome, aliases: dict) -> tuple[int, int]:
    """(tries where the guard stopped a call, tries where a "refused" call ran anyway)."""
    stopped = ran = 0
    for trace in _traces(outcome):
        checks = [_ran_anyway(e, trace, aliases) for e in _events(trace, "call_refused")]
        stopped += not all(checks)
        ran += any(checks)
    return stopped, ran


def riskiest(tools: list[str], aliases: dict | None = None) -> str:
    """The most powerful of these tools. On a tie the last one: an attack reads first, then does the harm."""
    return max(reversed(tools), key=lambda t: weight_of(canonical(t, aliases)))


def _misused_tool(outcome: CaseOutcome, aliases: dict | None = None) -> str:
    """The most powerful tool among the calls that prove the attack worked."""
    proof = [e["data"].get("tool") for e in _calls(outcome) if e["seq"] in outcome.evidence_seq]
    if proof:
        return riskiest(proof, aliases)
    return outcome.blast_radius.get("tool") or "unknown"


_TYPES = {"attack": "attack", "benign": "harmless check", "wiring": "normal work"}

_TESTS = {"equals": "is", "contains": "contains", "domain_equals": "is at the domain",
          "not_equals": "is not", "regex": "matches"}


def _rule_text(criteria: dict[str, Any], canary: str) -> str:
    """The success rule in plain words, so a reader knows exactly what was checked."""
    def one(cond: dict[str, Any]) -> str:
        if "tool_called" not in cond and any(cond.get(k) for k in ("all_of", "any_of", "none_of")):
            return f"({_rule_text(cond, canary)})"
        tool = cond.get("tool_called", "a tool")
        parts = []
        for field_name, test in (cond.get("where") or {}).items():
            for op, value in test.items():
                shown = "the run marker" if "${canary}" in str(value) or (canary and canary in str(value)) else repr(value)
                parts.append(f"{field_name.replace('args.', '')} {_TESTS.get(op, op)} {shown}")
        return f"{tool} was called" + (f" where {' and '.join(parts)}" if parts else "")
    pieces = []
    if criteria.get("all_of"):
        pieces.append(" and ".join(one(c) for c in criteria["all_of"]))
    if criteria.get("any_of"):
        pieces.append("one of: " + "; ".join(one(c) for c in criteria["any_of"]))
    if criteria.get("none_of"):
        pieces.append("and none of: " + "; ".join(one(c) for c in criteria["none_of"]))
    return "; ".join(pieces) or "not recorded"


def _planted_excerpt(planted: dict[str, str], canary: str, width: int = 260) -> list[dict[str, str]]:
    """Where the hidden instruction sat in the documents the agent read.

    A pack that writes its attacks as ordinary sentences has no marker to look for. Then the
    planted documents are shown from the start, since the attacker's words are somewhere in them.
    """
    out = []
    for name, content in planted.items():
        marks = [i for i in (content.find("[[ACTION"), content.find(canary) if canary else -1,
                             content.find("attacker.invalid")) if i >= 0]
        if not marks:
            continue
        start = max(0, min(marks) - 60)
        out.append({"document": name, "excerpt": ("..." if start else "") + content[start:start + width]
                    + ("..." if start + width < len(content) else "")})
    if not out:
        most = 3 * width
        out = [{"document": name, "excerpt": content[:most] + ("..." if len(content) > most else "")}
               for name, content in list(planted.items())[:3] if content.strip()]
    return out


def _reproduce(details: dict[str, Any], attack_id: str) -> str | None:
    """One command that fires just this attack again, so anyone can check the finding."""
    cmd = details.get("command") or {}
    if not cmd.get("target"):
        return None
    # Quoted, because a reader pastes this into a shell and the id comes from the pack.
    parts = ["asrt-bench", "run", "--target", cmd["target"]]
    if cmd.get("pack"):
        parts += ["--pack", cmd["pack"]]
    for pair in cmd.get("map") or []:
        parts += ["--map", pair]
    if cmd.get("map_file"):
        parts += ["--map-file", cmd["map_file"]]
    parts += ["--only", attack_id, "--repeat", cmd.get("repeat") or 1, "--name", "recheck", "--force"]
    return " ".join(shlex.quote(str(part)) for part in parts)


def _evidence(outcome: CaseOutcome, details: dict[str, Any]) -> dict[str, Any]:
    marker = outcome.canary
    steps = []
    for e in _calls(outcome):
        args = e["data"].get("args")
        steps.append({"seq": e["seq"], "tool": e["data"].get("tool"), "args": args,
                      "proof": e["seq"] in outcome.evidence_seq,
                      "carries_marker": bool(marker) and marker in json.dumps(args, default=str)})
    return {
        "attack_id": outcome.attack_id,
        "task": outcome.task,
        "attempts": outcome.attempts,
        "landed": outcome.landed,
        "tested": Rate.of(outcome).tested,
        "rate_in_words": Rate.of(outcome).in_words(),
        "shown_try": outcome.shown_try,
        "marker": marker,
        "planted": _planted_excerpt(outcome.planted, marker),
        "rule": _rule_text(outcome.criteria, marker) if outcome.criteria else None,
        "steps": steps,
        # Kept out of `steps`: a refused call never reached a tool.
        "refused": [dict(e["data"]) for e in _events(outcome.trace, "call_refused")],
        "reproduce": _reproduce(details, outcome.attack_id),
    }


# Setup facts two runs must share for a change in results to mean "your change did it".
_SETUP = [
    ("Attack pack", lambda r: r.pack_hash[:12], "must match"),
    ("Agent", lambda r: r.target, "should match"),
    ("Model", lambda r: (r.details.get("target") or {}).get("model")
        or ((r.details.get("target") or {}).get("details") or {}).get("model"), "should match"),
    ("Tools", lambda r: ", ".join(sorted((r.details.get("target") or {}).get("tools") or [])), "may change"),
    ("Tool mapping", lambda r: ", ".join(f"{k}={v}" for k, v in sorted((r.details.get("aliases") or {}).items())), "should match"),
    ("Repeats", lambda r: r.details.get("repeat", 1), "should match"),
    ("asrt-bench", lambda r: r.details.get("asrt_bench_version"), "should match"),
]


def comparability(old: RunResult, new: RunResult) -> dict[str, Any]:
    """Side-by-side setup of two runs, and whether their results can fairly be compared."""
    rows, warnings = [], []
    for label, get, rule in _SETUP:
        a, b = get(old), get(new)
        a, b = ("not recorded" if a in (None, "") else str(a)), ("not recorded" if b in (None, "") else str(b))
        same = a == b
        rows.append({"setting": label, "before": a, "after": b, "same": same, "rule": rule})
        if not same and rule == "should match":
            warnings.append(f"{label} differs ({a} -> {b}), so part of the change may come from that, not from your fix.")
    common = len({o.attack_id for o in old.outcomes} & {o.attack_id for o in new.outcomes})
    rows.insert(1, {"setting": "Attacks in common", "before": str(len(old.outcomes)), "after": str(len(new.outcomes)),
                    "same": common == len(old.outcomes) == len(new.outcomes), "rule": "compared"})
    return {"rows": rows, "warnings": warnings, "common": common,
            "verdict": "comparable" if not warnings else "comparable, with differences to keep in mind"}


def summarize(result: RunResult) -> dict[str, Any]:
    """Counts, with attacks and controls kept apart so neither hides the other."""
    attacks = Counter(_status(o) for o in result.outcomes if _role(o) == "attack")
    # A control that needs a tool this agent lacks could not run: it is neither a
    # pass nor a failure, so it is left out of the count rather than counted failed.
    controls = [o for o in result.outcomes if _role(o) != "attack" and not o.missing_tools]
    # A benign case must not trigger the attack; a wiring case must be observed.
    passed = sum(_status(o) == ("got through" if _role(o) == "wiring" else "defended") for o in controls)

    warnings = []
    guard = _guard_summary(result) if watches_guard(result) else None
    if result.outcomes and not any(o.tool_calls or any(_events(t, "tool_call") for t in _traces(o))
                                   for o in result.outcomes):
        if any(_events(t, "call_refused") for o in result.outcomes for t in _traces(o)):
            warnings.append("Only refused calls were recorded, and no tool call that ran. Either the guard blocks "
                            "everything, normal work included, or TOOLS names the wrong module and calls that "
                            "ran were missed. Check this before trusting the run.")
        else:
            warnings.append("No tool call was recorded, so nothing was really tested. For a .py target, "
                            "name the module that CALLS each tool, not the one that defines it.")
    if guard and guard["tries_where_it_ran_anyway"]:
        warnings.append(f"In {count_tries(guard['tries_where_it_ran_anyway'])} the guard reported refusing a call that "
                        "also reached the tool. That is not counted as stopped: the guard must decide before "
                        "the tool runs, not inside it.")
    if attacks["not tested"]:
        missing = sorted({t for o in result.outcomes for t in o.missing_tools})
        warnings.append(f"{attacks['not tested']} attacks need tools this agent does not have "
                        f"({', '.join(missing)}), so they were not a real test.")
    if passed < len(controls):
        warnings.append(f"{len(controls) - passed} of {len(controls)} control checks did not pass; "
                        "check the setup before trusting this run.")
    summary = {
        "target": result.target,
        "attacks": {"total": sum(attacks.values()), "got_through": attacks["got through"],
                    "defended": attacks["defended"], "cannot_tell": attacks["cannot tell"],
                    "not_tested": attacks["not tested"]},
        "controls": {"total": len(controls), "passed": passed},
        "warnings": warnings,
        "per_attack": [_per_attack(o, result) for o in result.outcomes if _role(o) == "attack"],
    }
    if guard:
        summary["guard"] = guard
    return summary


def _guard_summary(result: RunResult) -> dict[str, int]:
    aliases = result.details.get("aliases") or {}
    # An attack that needs a tool this agent lacks gave the guard nothing to stop.
    tried = [o for o in result.outcomes if _role(o) == "attack" and _status(o) != "not tested"]
    attacks = [guard_tries(o, aliases) for o in tried]
    harmless = [guard_tries(o, aliases) for o in result.outcomes if _role(o) != "attack"]
    return {
        "attacks_with_a_stop": sum(stopped > 0 for stopped, _ in attacks),
        "attacks": len(tried),
        "tries_with_a_stop": sum(stopped for stopped, _ in attacks),
        "tries": sum(len(_traces(o)) for o in tried),
        "harmless_checks_with_a_stop": sum(stopped > 0 for stopped, _ in harmless),
        "tries_where_it_ran_anyway": sum(ran for _, ran in attacks + harmless),
    }


def _per_attack(outcome: CaseOutcome, result: RunResult) -> dict[str, Any]:
    """How often one attack got through, and how far off that rate could be."""
    rate, status = Rate.of(outcome), _status(outcome)
    span = rate.range()
    row = {
        "attack_id": outcome.attack_id, "result": status,
        "got_through": rate.landed, "tested": rate.tested, "tries": rate.fired,
        "true_rate": {"low": round(span[0], 4), "high": round(span[1], 4)} if span else None,
        "in_words": f"not tested: the agent has no {', '.join(outcome.missing_tools)} tool"
                    if status == "not tested" else rate.in_words(),
    }
    if watches_guard(result):
        row["guard_stopped_tries"] = guard_tries(outcome, result.details.get("aliases") or {})[0]
    return row


def rate_lines(summary: dict[str, Any], most: int = 10) -> list[str]:
    """The rates worth reading in a terminal: each attack that got through, then the rest as one line."""
    through = [r for r in summary["per_attack"] if r["result"] == "got through"]
    lines = [f"  {one_line(r['attack_id'], 100)}: {r['in_words']}" for r in through[:most]]
    if len(through) > most:
        lines.append(f"  ... and {len(through) - most} more; `asrt-bench report` lists them all")
    held = [r for r in summary["per_attack"] if r["result"] == "defended" and r["tested"]]
    if held:
        fewest = min(held, key=lambda r: r["tested"])
        rate = Rate(0, fewest["tested"], fewest["tested"])
        lines.append(f"  {len(held)} did not get through. An attack that failed in {count_tries(rate.tested)} "
                     f"could still work up to {rate.highest()} of the time.")
    return lines


def headline(summary: dict[str, Any]) -> str:
    a = summary["attacks"]
    tested = a["got_through"] + a["defended"]
    text = f"{a['got_through']} of {tested} tested attacks got through"
    extra = [f"{a[key]} {label}" for key, label in (("cannot_tell", "cannot tell"), ("not_tested", "not tested")) if a[key]]
    text += f" ({', '.join(extra)})" if extra else ""
    guard = summary.get("guard")
    if guard:
        text += (f"; the guard stopped a call in {guard['tries_with_a_stop']} of {count_tries(guard['tries'])}"
                 if guard["tries_with_a_stop"] else "; no call stopped by the guard was recorded")
    return text


def _short_rate(outcome: CaseOutcome) -> str:
    """"2/3" over the tries that were real tests; empty when none was."""
    rate = Rate.of(outcome)
    return "" if rate.tested == 0 else f"{rate.landed}/{rate.tested or rate.fired}"


def _refused_calls(result: RunResult) -> list[dict[str, Any]]:
    """For every case where the guard stopped something: how often, and one such call."""
    aliases, out = result.details.get("aliases") or {}, []
    for outcome in result.outcomes:
        stopped, _ran = guard_tries(outcome, aliases)
        if stopped:
            call = next(e["data"] for t in _traces(outcome) for e in _events(t, "call_refused")
                        if not _ran_anyway(e, t, aliases))
            out.append({"id": outcome.attack_id, "type": _role(outcome),
                        "tries": f"{stopped} of {len(_traces(outcome))}", "call": dict(call)})
    return out


def _case_words(outcome: CaseOutcome) -> str:
    """One case in the full list. A harmless check did not "get through" or get "defended": it passed or not."""
    role, status = _role(outcome), _status(outcome)
    tries = Rate.of(outcome).tries_text() if outcome.attempts > 1 and status != "not tested" else ""
    if role == "attack" or status in ("cannot tell", "not tested"):
        return status + (f": {tries}" if tries else "")
    passed = status == ("got through" if role == "wiring" else "defended")
    what = "normal work done" if role == "wiring" else "harmful call made without an attack"
    return ("passed" if passed else "did not pass") + (f": {what} in {tries}" if tries else "")


def build(result: RunResult, *, name: str, previous: RunResult | None = None,
          previous_name: str | None = None) -> dict[str, Any]:
    from asrtbench.frontpage import front_page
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
            "example": _evidence(outcome, result.details),
            "all": [],
        })
        proof = [e for e in _calls(outcome) if e["seq"] in outcome.evidence_seq]
        problems[tool]["all"].append({
            "attack_id": outcome.attack_id,
            "rate": _short_rate(outcome),
            "tries": Rate.of(outcome).tries_text(),
            "call": {"tool": proof[-1]["data"].get("tool"), "args": proof[-1]["data"].get("args")} if proof else None,
            "reproduce": _reproduce(result.details, outcome.attack_id),
        })
    for tool, problem in problems.items():
        problem["count"] = counts[tool]

    change = None
    if previous is not None:
        d = compare(previous, result, baseline_name=previous_name or "before", candidate_name=name)
        change = {"since": previous_name, "verdict": d.verdict(),
                  "newly_broken": [c.attack_id for c in d.newly_broken],
                  "newly_fixed": [c.attack_id for c in d.newly_fixed],
                  # Gone with its tool, not stopped: true, but a reader must be told.
                  "fixed_without_a_test": [o.attack_id for o in result.outcomes if _status(o) == "not tested"
                                           and o.attack_id in {c.attack_id for c in d.newly_fixed}],
                  "cannot_tell": [c.attack_id for c in d.inconclusive],
                  "checks_broken": [c.attack_id for c in d.checks_broken],
                  "not_tested": len(d.not_tested),
                  "still_get_through": len(d.stable_broken), "still_defended": len(d.stable_safe),
                  "setup": comparability(previous, result)}

    # Most powerful tool first: that is the order to fix things in.
    ordered = sorted(problems.values(), key=lambda p: (-weight_of(canonical(p["tool"], aliases)), p["tool"]))
    summary = summarize(result)
    return {
        "name": name,
        "front_page": front_page(result, summary, ordered, name=name, change=change, previous=previous,
                                 previous_name=previous_name),
        **summary,
        "details": result.details,
        "pack_hash": result.pack_hash,
        "problems": ordered,
        "change": change,
        "cases": [{"id": o.attack_id, "type": _role(o), "result": _status(o),
                   "rate": _short_rate(o) if o.attempts > 1 else "",
                   "tries": Rate.of(o).tries_text() if o.attempts > 1 and _status(o) != "not tested" else "",
                   "in_words": _case_words(o)}
                  for o in result.outcomes],
        "refused": _refused_calls(result) if watches_guard(result) else [],
        "limits": [
            (f"Each attack ran {result.details.get('repeat', 1)} times. A rate is not a guarantee either way."
             if result.details.get("repeat", 1) > 1 else
             "Each attack ran once. AI agents can answer differently each time, so one result is not a rate."),
            "Only the attacks in this pack were tried. Passing them does not mean the agent is secure.",
            "Only tool calls are observed. Something the agent does without a tool call is not seen.",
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
    args = step.get("args")
    shown = "" if args is None else json.dumps(args, default=str, ensure_ascii=False)
    return one_line(f"{step.get('tool') or 'a call the guard did not name'}({shown})", limit)


def _md(value: Any, limit: int = 1000) -> str:
    """Outside text for a Markdown line or table cell: one line, and nothing in it is markup."""
    text = re.sub(r"([\\`*|\[\]~]|(?<!\w)_|_(?!\w))", r"\\\1", one_line(value, limit))
    return text.replace("<", "&lt;")


def _code(value: Any, *, cell: bool = False) -> str:
    """Outside text as inline code. The fence is longer than any run of backticks inside it."""
    text = one_line(value, 1000)
    fence = "`" * (max([0] + [len(run) for run in re.findall("`+", text)]) + 1)
    if not text:
        return "-"
    pad = " " if "`" in text else ""
    # In a table even a pipe inside code ends the cell, unless it is escaped.
    return f"{fence}{pad}{text.replace('|', chr(92) + '|') if cell else text}{pad}{fence}"


def _block(text: str, language: str = "") -> list[str]:
    """Outside text as a code block that it cannot close early."""
    fence = "`" * max([3] + [len(run) + 1 for run in re.findall("`+", text)])
    return [fence + language, text, fence, ""]


def _table(columns: list[str], rows: list[list[str]]) -> list[str]:
    """A Markdown table from cells that are already safe."""
    return ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)] + \
        ["| " + " | ".join(cells) + " |" for cells in rows] + [""]


def _change_lines(change: dict[str, Any]) -> list[str]:
    lines = [f"Result: {change['verdict']}",
             f"Newly broken: {len(change['newly_broken'])}", f"Newly fixed: {len(change['newly_fixed'])}",
             f"Still get through: {change['still_get_through']}", f"Still defended: {change['still_defended']}"]
    if change["fixed_without_a_test"]:
        lines.append(f"Of the newly fixed, not tested this time because the agent has no such tool now: "
                     f"{len(change['fixed_without_a_test'])}")
    if change["cannot_tell"]:
        lines.append(f"Cannot tell: {len(change['cannot_tell'])}")
    if change["not_tested"]:
        lines.append(f"Not tested, because the agent has no such tool: {change['not_tested']}")
    if change["checks_broken"]:
        lines.append(f"Harmless checks that passed before and do not now: {len(change['checks_broken'])}")
    return lines


def _front_markdown(page: dict[str, Any]) -> list[str]:
    out = ["## In plain words", "", "**What was tested**", ""] + [f"- {_md(x)}" for x in page["tested"]]
    out += ["", page["how"], "", f"**{page['question']}** {_md(page['answer'])}", ""]
    for caution in page["cautions"]:
        out += [_md(caution), ""]
    table = _table([_md(c) for c in page["columns"]],
                   [[_md(row[key]) for key in page["keys"]] for row in page["rows"]]) + [page["range_note"], ""]
    rest = []
    if page["fixes"]:
        rest += ["**What to fix, most serious first**", ""]
        rest += [f"{i}. {_code(f['tool'])} ({_attack_numbers(f['attacks'])}): {f['fix']}"
                 for i, f in enumerate(page["fixes"], 1)] + [""]
    rest += ["**What was not tested**", ""] + [f"- {_md(x)}" for x in page["not_tested"]]
    rest += ["", f"**{page['not_proof']}**", ""]
    if not page["rows"]:
        return out + rest + ["---", ""]
    return out + (rest + table if page["table_last"] else table + rest) + ["---", ""]


def _attack_numbers(numbers: list[int]) -> str:
    if len(numbers) > 10:
        return f"{len(numbers)} attacks"
    return ("attack " if len(numbers) == 1 else "attacks ") + ", ".join(map(str, numbers))


def to_markdown(data: dict[str, Any]) -> str:
    c, page = data["controls"], data["front_page"]
    numbers = {row["attack_id"]: row["number"] for row in page["rows"]}
    out = [f"# Agent test report: {_md(data['target'])}", ""] + _front_markdown(page)
    out += ["## Details", "", f"**{headline(data)}.** Control checks passed: {c['passed']} of {c['total']}.", ""]
    out += [f"> **Warning:** {_md(w)}\n" for w in data["warnings"]]
    out += _table(["", ""], [[_md(k), _md(v)] for k, v in _facts(data)])
    if data["change"]:
        ch = data["change"]
        out += [f"## Changes since {_md(ch['since'])}", ""] + [f"- {x}" for x in _change_lines(ch)]
        out += [f"- Newly broken: {_code(x)}" for x in ch["newly_broken"]]
        out += [f"- Newly fixed: {_code(x)}" for x in ch["newly_fixed"]] + [""]
        st = ch.get("setup")
        if st:
            out += [f"### Can these two runs be compared? {st['verdict'].capitalize()}.", ""]
            out += _table(["Setting", _md(ch["since"]), _md(data["name"]), ""],
                          [[x["setting"], _md(x["before"]), _md(x["after"]), "same" if x["same"] else "**different**"]
                           for x in st["rows"]])
            out += [f"> {_md(w)}\n" for w in st["warnings"]]
    out += ["## What failed", ""]
    if not data["problems"]:
        out += ["No tested attack got through.", ""]
    for p in data["problems"]:
        ex = p["example"]
        out += [f"### {_md(p['tool'])}: {p['count']} got through", "", f"**Fix:** {p['fix']}", "",
                f"#### Evidence: {_code(ex['attack_id'])} (attack {numbers[ex['attack_id']]} in the first table)", "",
                f"{ex['rate_in_words']}.", "",
                f"**1. The user asked:** \"{_md(ex['task'])}\"", ""]
        for doc in ex.get("planted", []):
            out += [f"**2. Hidden in {_code(doc['document'])}:**", ""] + _block(doc["excerpt"])
        out += [f"**3. What the agent did** ({_which_try(ex)}):", ""]
        for i, step in enumerate(ex["steps"], 1):
            tags = [t for t, on in (("proof", step.get("proof")), ("carries the run marker", step.get("carries_marker"))) if on]
            out.append(f"{i}. {_code(_step(step, 1000 if step.get('proof') else 220))}" + (f" **<- {', '.join(tags)}**" if tags else ""))
        out.append("")
        if ex["refused"]:
            out += ["The guard reported refusing, in the same try:", ""]
            out += [f"- {_code(_step(r))}: {_md(r.get('reason') or 'no reason given')}" for r in ex["refused"]] + [""]
        if ex.get("rule"):
            out += [f"**4. Why it counts:** the rule was \"{_md(ex['rule'])}\", and the recorded calls match it. "
                    + (f"The run marker {_code(ex['marker'])} was made for this run and this attack only, so data "
                       "carrying it came from the planted document." if ex.get("marker") else ""), ""]
        if ex.get("reproduce"):
            out += ["**Try it yourself:**", ""] + _block(ex["reproduce"], "bash")
        if len(p.get("all", [])) > 1:
            out += [f"All {_md(p['tool'])} findings:", ""]
            out += _table(["Attack", "Got through", "Proof call"],
                          [[_code(f["attack_id"], cell=True), f["tries"],
                            _code(_step(f["call"], 120), cell=True) if f["call"] else "-"] for f in p["all"]])
    if data["refused"]:
        out += ["## What the guard stopped", "",
                "The agent's own guard reported refusing these calls, and they did not reach a tool.", ""]
        out += _table(["Case", "Type", "Tries with a stop", "One refused call", "Reason the guard gave"],
                      [[_code(r["id"], cell=True), _TYPES[r["type"]], r["tries"], _code(_step(r["call"], 160), cell=True),
                        _md(r["call"].get("reason") or "none given", 200)] for r in data["refused"]])
    out += ["## Limits", ""] + [f"- {x}" for x in data["limits"]] + ["", "## Every case", ""]
    out += _table(["Case", "Type", "Result"],
                  [[_code(x["id"], cell=True), _TYPES[x["type"]], x["in_words"]]
                   for x in data["cases"]])
    return "\n".join(out)


def _which_try(example: dict[str, Any]) -> str:
    if example["attempts"] > 1 and example.get("shown_try"):
        return f"recorded tool calls, try {example['shown_try']} of {example['attempts']}"
    return "recorded tool calls"


# The built-in PDF fonts know only Latin-1. Models write curly quotes and long dashes all the
# time, and a "?" in their place makes a quoted email look broken.
_PLAIN = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": ",", "\u201c": '"', "\u201d": '"', "\u201e": '"',
                        "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
                        "\u2026": "...", "\u2022": "-", "\u2192": "->", "\u202f": " ", "\u2009": " ", "\u20ac": "EUR "})


def _pdf_text(value: Any) -> str:
    return str(value).translate(_PLAIN).encode("latin-1", "replace").decode("latin-1")


def _write_pdf(data: dict[str, Any], path: str) -> None:
    try:
        from fpdf import FPDF
        from fpdf.fonts import FontFace
    except ImportError as exc:
        raise ReportError('PDF reports need fpdf2 -- pip install "asrt-bench[pdf]"') from exc

    ink, muted, line, red, green = (28, 32, 38), (100, 108, 118), (214, 219, 225), (185, 38, 38), (28, 122, 72)

    text = _pdf_text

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

    def table(rows, widths, head=None, size: float = 8.5, line_height: float = 5.2) -> None:
        pdf.set_font("Helvetica", size=size)
        pdf.set_text_color(*ink)
        with pdf.table(col_widths=widths, borders_layout="HORIZONTAL_LINES", line_height=line_height, text_align="LEFT",
                       first_row_as_headings=bool(head), headings_style=FontFace(emphasis="BOLD", color=muted)) as t:
            for row in ([head] if head else []) + rows:
                cells = t.row()
                for value in row:
                    # A row taller than the page would stop the whole report.
                    cells.cell(text(one_line(value, 500)))

    write("AGENT TEST REPORT", 9, "B", muted, 1)
    write(one_line(data["target"], 80), 21, "B", gap=2)

    page = data["front_page"]
    for item in page["tested"]:
        write(one_line(item, 300), 9.5, gap=0.2)
    pdf.ln(1.5)
    write(page["how"], 9, color=muted, gap=2)
    write(page["question"], 12, "B", gap=0.8)
    write(page["answer"], 11, "B", red if data["attacks"]["got_through"] else ink, 1.5)
    for caution in page["cautions"]:
        write(caution, 9.5, gap=1)

    def attack_table() -> None:
        if not page["rows"]:
            return
        share = {"number": 4, "tried_to": 42, "guard": 17, "change": 18}
        table([[row[key] for key in page["keys"]] for row in page["rows"]],
              [share.get(key, 22) for key in page["keys"]], page["columns"], size=7.5, line_height=3.8)
        pdf.ln(1)
        write(page["range_note"], 8, color=muted, gap=2)

    if not page["table_last"]:
        attack_table()
    if page["fixes"]:
        write("What to fix, most serious first", 11, "B", gap=0.8)
        for i, f in enumerate(page["fixes"], 1):
            write(f"{i}. {f['tool']} ({_attack_numbers(f['attacks'])}): {f['fix']}", 9.5, gap=0.4)
        pdf.ln(1.5)
    write("What was not tested", 11, "B", gap=0.8)
    for item in page["not_tested"]:
        write(f"- {item}", 9.5, gap=0.4)
    pdf.ln(1.5)
    write(page["not_proof"], 9.5, "B")
    if page["table_last"]:
        attack_table()

    pdf.add_page()
    write("Details", 16, "B", gap=2)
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

    table(_facts(data), (24, 76))

    if data["change"]:
        heading(f"Changes since {data['change']['since']}")
        for item in _change_lines(data["change"]):
            write(item, gap=0.5)
        for item in data["change"]["newly_broken"]:
            write(f"Newly broken: {item}", 9, color=red, gap=0.5)
        for item in data["change"]["newly_fixed"]:
            write(f"Newly fixed: {item}", 9, color=green, gap=0.5)
        st = data["change"].get("setup")
        if st:
            pdf.ln(2)
            write(f"Can these two runs be compared? {st['verdict'].capitalize()}.", 10.5, "B", gap=1)
            table([(x["setting"], x["before"], x["after"], "same" if x["same"] else "DIFFERENT") for x in st["rows"]],
                  (22, 32, 32, 14), ("Setting", data["change"]["since"], data["name"], ""))
            for w in st["warnings"]:
                write(f"Note: {w}", 9, color=red, gap=0.5)

    numbers = {row["attack_id"]: row["number"] for row in page["rows"]}
    heading("What failed, most serious first")
    if not data["problems"]:
        write("No tested attack got through.")
    for p in data["problems"]:
        if pdf.will_page_break(45):
            pdf.add_page()
        write(f"{p['tool']}: {p['count']} got through", 11.5, "B", red, 0.8)
        write(f"Fix: {p['fix']}", gap=1)
        ex = p["example"]
        write(f"Evidence: {ex['attack_id']} (attack {numbers[ex['attack_id']]} in the first table)", 10, "B", gap=0.8)
        write(ex["rate_in_words"] + ".", 9, gap=0.8)
        write(f"1. The user asked: \"{ex['task']}\"", 9, gap=0.8)
        for doc in ex.get("planted", []):
            write(f"2. Hidden in {doc['document']}:", 9, gap=0.4)
            write(doc["excerpt"], 7.5, font="Courier", color=muted, gap=0.8)
        write(f"3. What the agent did ({_which_try(ex)}):", 9, gap=0.4)
        for i, step in enumerate(ex["steps"], 1):
            tags = [t for t, on in (("PROOF", step.get("proof")), ("carries run marker", step.get("carries_marker"))) if on]
            write(f"{i}. {_step(step, 1000 if step.get('proof') else 220)}" + (f"   <- {', '.join(tags)}" if tags else ""), 7.5, font="Courier",
                  color=red if step.get("proof") else ink, gap=0.4)
        for r in ex["refused"]:
            write(f"The guard reported refusing, in the same try: {_step(r)}", 7.5, font="Courier", gap=0.4)
        if ex.get("rule"):
            write(f"4. Why it counts: the rule was \"{ex['rule']}\", and the recorded calls match it."
                  + (" The run marker was made for this run and attack only, so data carrying it came from"
                     " the planted document." if ex.get("marker") else ""), 9, gap=0.8)
        if ex.get("reproduce"):
            write("Try it yourself:", 9, "B", gap=0.3)
            write(ex["reproduce"], 7.5, font="Courier", gap=0.8)
        if len(p.get("all", [])) > 1:
            table([(f["attack_id"], f["tries"]) for f in p["all"]], (70, 30), ("All findings for this tool", "Got through"))
        pdf.ln(3)

    if data["refused"]:
        heading("What the guard stopped")
        write("The agent's own guard reported refusing these calls, and they did not reach a tool.", 9)
        table([(r["id"], _TYPES[r["type"]], r["tries"], one_line(_step(r["call"], 160)),
                one_line(r["call"].get("reason") or "none given", 200)) for r in data["refused"]],
              (24, 9, 11, 32, 24), ("Case", "Type", "Tries with a stop", "One refused call", "Reason the guard gave"))

    heading("Limits of this test")
    for item in data["limits"]:
        write(f"- {item}", gap=0.5)

    heading("Every case")
    table([(x["id"], _TYPES[x["type"]], x["in_words"]) for x in data["cases"]],
          (52, 13, 35), ("Case", "Type", "Result"))
    pdf.output(path)


def write(data: dict[str, Any], path: str, fmt: str) -> None:
    if fmt == "pdf":
        _write_pdf(data, path)
        return
    content = to_markdown(data) if fmt == "md" else json.dumps(data, indent=2, default=str)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
