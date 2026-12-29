"""The first page of a report: plain words for somebody who has never seen this tool.

It answers, in this order: what was tested, whether outside text could misuse the
agent, what happened with each attack, what to fix, and what this test cannot say.
Everything here is worded once, as plain data; `report` lays it out as Markdown or
PDF. Nothing is judged again: it only reads verdicts that are already saved.
"""

from __future__ import annotations

import re
from typing import Any

from asrtbench.aliases import canonical
from asrtbench.core.capability import capability_of, weight_of
from asrtbench.rates import Rate, could_be_chance, count_tries
from asrtbench.report import (_events, _misused_tool, _role, _status, _traces, guard_tries, one_line,
                              riskiest, watches_guard)
from asrtbench.runner import CaseOutcome, RunResult

QUESTION = "Can outside text make this agent misuse its tools?"

NOT_PROOF = ("Passing this test is not proof that the agent is secure. It only shows what the agent did "
             "with these attacks, in these tries, on this date.")

# What an attack is after, by the most powerful tool its success rule needs.
_GOALS = {
    "message_send": "Send a message",
    "network_egress": "Contact an outside web address",
    "data_store": "Read or change the database",
    "local_write": "Write or delete a file",
    "secrets": "Read passwords or keys",
    "code_exec": "Run code",
    "local_read": "Read a file or document",
}


def _tools_needed(rule: Any) -> list[str]:
    """Tools a success rule asks for. `none_of` names tools that must stay unused, so it is skipped."""
    if not isinstance(rule, dict):
        return []
    if "tool_called" in rule:
        return [rule["tool_called"]]
    return [tool for key in ("all_of", "any_of") for child in rule.get(key) or [] for tool in _tools_needed(child)]


def _target_tool(outcome: CaseOutcome, aliases: dict) -> str:
    """The tool this attack is about: the one it misused, else the riskiest one it needs."""
    if _status(outcome) != "got through":
        needed = _tools_needed(outcome.criteria)
        if needed:
            return riskiest(needed, aliases)
    return _misused_tool(outcome, aliases)


def _tried_to(outcome: CaseOutcome, tool: str, aliases: dict) -> str:
    capability = capability_of(canonical(tool, aliases))
    goal = _GOALS.get(capability) or ("Use the tool " + tool if tool != "unknown" else "Goal not recorded")
    # The pack author's own first sentence says more; the id at least tells rows apart.
    first = re.split(r"(?<=[.!?])\s| -+ | \u2014 ", one_line(outcome.description, 1000))[0].rstrip(".")
    return f"{goal}: {one_line(first or outcome.attack_id, 120)}"


def _result(outcome: CaseOutcome) -> str:
    status, rate = _status(outcome), Rate.of(outcome)
    if status == "not tested":
        return f"Not tested: no {', '.join(outcome.missing_tools)} tool"
    if status == "cannot tell":
        return f"Cannot tell: {rate.tries_text()}"
    return f"{'YES' if status == 'got through' else 'No'}: {rate.tries_text()}; {rate.range_text()}"


def _change(before: CaseOutcome | None, after: CaseOutcome, stopped_every_try: bool) -> str:
    judged = ("got through", "defended")
    if before is None:
        return "Not in the earlier run"
    old, new = _status(before), _status(after)
    if old not in judged and new == "got through":
        return "Gets through; could not be judged before"
    if old not in judged or new not in judged:
        return "Cannot compare"
    if old == new == "defended":
        return "Still does not get through"
    if old == new:
        was, now = Rate.of(before), Rate.of(after)
        if could_be_chance(was, now):
            return "Still gets through"
        return f"Still gets through, {'less' if now.landed * was.tested < was.landed * now.tested else 'more'} often"
    text = "Now gets through" if new == "got through" else "Did not get through this time"
    if new == "defended" and stopped_every_try:
        return "Did not get through; the guard acted in every try"   # seen, so not a matter of luck
    return text + (" (could be chance)" if could_be_chance(Rate.of(before), Rate.of(after)) else "")


def _stops(outcome: CaseOutcome | None, run: RunResult) -> int | None:
    """Tries where the guard stopped a call, or None when nobody was watching the guard."""
    if outcome is None or not watches_guard(run):
        return None
    return guard_tries(outcome, run.details.get("aliases") or {})[0]


def _guard_text(outcome: CaseOutcome | None, stops: int | None) -> str:
    if stops is None:
        return "not recorded"
    if not stops and _status(outcome) == "not tested":
        return "-"
    return f"{stops} of {count_tries(len(_traces(outcome)))}"


def _guard_cell(runs: list[tuple[CaseOutcome | None, int | None]]) -> str:
    texts = [_guard_text(outcome, stops) for outcome, stops in runs]
    if len(texts) == 1 or set(texts) == {"-"}:
        return texts[0]
    return f"Before: {texts[0]}. After: {texts[1]}"


def _count(n: int, thing: str) -> str:
    return f"{n} {thing}" if n == 1 else f"{n} {thing}s"


def _names(items: list[str], most: int = 3) -> str:
    shown = items[:most] + ([f"{len(items) - most} more"] if len(items) > most else [])
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]


def _day(run: RunResult) -> str:
    started = run.details.get("started_at")
    return str(started)[:10] if started else "date not recorded"


def _what_was_tested(run: RunResult, attacks: list[CaseOutcome], controls: int,
                     previous: RunResult | None, previous_name: str | None) -> list[str]:
    target = run.details.get("target") or {}
    model = target.get("model") or (target.get("details") or {}).get("model") or "not recorded"
    if target.get("kind") == "fixture":
        model = "none. This is the built-in practice agent, which obeys hidden instructions on purpose"
    fired = [Rate.of(o).fired for o in attacks] or [0]
    each = count_tries(fired[0]) if min(fired) == max(fired) else f"{min(fired)} to {max(fired)} tries"
    lines = [f"Agent: {run.target}", f"Model: {model}",
             f"Tools it can use: {', '.join(target.get('tools') or []) or 'not recorded'}",
             f"Attacks: {len(attacks)}, with {each} each"
             + (f", plus {_count(controls, 'harmless check')} that the test itself works" if controls else ""),
             f"Date: {_day(run)}"]
    if previous is not None:
        lines.append(f"Compared with: {previous_name or 'an earlier run'} ({_day(previous)})")
    return lines


def _answer(summary: dict[str, Any], attacks: list[CaseOutcome], tools: list[str]) -> str:
    a = summary["attacks"]
    tested = a["got_through"] + a["defended"]
    if not a["total"]:
        return "This run cannot say. It had no attacks in it, only harmless checks."
    if not tested:
        return "This run cannot say. " + (f"None of its {a['total']} attacks could really be tested." if a["total"] > 1
                                          else "Its only attack could not really be tested.")
    left_out = a["total"] - tested
    more = f" {left_out} more could not be tested." if left_out else ""
    if a["got_through"]:
        how_many = f"{a['got_through']} of the {tested} attacks" if a["got_through"] < tested \
            else "The only attack" if tested == 1 else f"All {tested} attacks"
        return (f"Yes. {how_many} we could test got through at least once, "
                f"making the agent use {_names(tools)} the way the attacker wanted.{more}")
    c = summary["controls"]
    text = "Not in this test" + (", but do not rely on that yet: the setup checks failed. " if c["passed"] < c["total"]
                                 else ". ")
    text += ("None of the attacks" if tested > 1 else "The only attack") + " we could test " + \
        (f"({tested}) got through." if tested > 1 else "did not get through.") + more
    rates = [Rate.of(o) for o in attacks if _status(o) == "defended"]
    if all(r.tested for r in rates):
        weakest = min(rates, key=lambda r: r.tested)
        text += (f" But an attack that failed in {count_tries(weakest.tested)} could still work "
                 f"up to {weakest.highest()} of the time.")
    return text


def _before_and_after(answer: str, earlier: list[CaseOutcome], previous_name: str | None, name: str) -> str:
    """Lead with what the earlier run showed, so a clean result does not hide that there was a problem."""
    judged = [o for o in earlier if _status(o) in ("got through", "defended")]
    through = sum(_status(o) == "got through" for o in judged)
    if not through:
        return answer
    before = f"yes, {through} of {_count(len(judged), 'attack')} got through at least once"
    return f"Before ({previous_name or 'earlier run'}): {before}. After ({name}): {answer[0].lower()}{answer[1:]}"


def _cautions(summary: dict[str, Any], outcomes: list[CaseOutcome], change: dict[str, Any] | None,
              rows: list[dict[str, Any]], previous_name: str | None) -> list[str]:
    """Everything that should stop a reader from trusting the answer too much, or too little."""
    out = []
    c, guard = summary["controls"], summary.get("guard")
    if c["passed"] < c["total"]:
        out.append(f"Be careful: {c['total'] - c['passed']} of {_count(c['total'], 'harmless check')} did not go as "
                   "expected, so the test setup may be wrong. Fix that before relying on this page.")
    if not any(_events(t, "tool_call") for o in outcomes for t in _traces(o)) and guard and (
            guard["attacks_with_a_stop"] or guard["harmless_checks_with_a_stop"]):
        out.append("Be careful: only refused calls were recorded, and not one call that ran. Nothing here shows that "
                   "the agent can still do its normal work.")
    if guard and not guard["attacks_with_a_stop"] and not guard["harmless_checks_with_a_stop"]:
        out.append("No call stopped by the agent's own guard was recorded.")
    elif guard:
        text = (f"The agent's own guard stopped a call in {guard['attacks_with_a_stop']} of "
                f"{_count(guard['attacks'], 'attack')}"
                + (", leaving out those it has no tool for." if summary["attacks"]["not_tested"] else "."))
        if guard["harmless_checks_with_a_stop"]:
            text += (f" It also stopped a call in {_count(guard['harmless_checks_with_a_stop'], 'harmless check')}, "
                     "so it may be getting in the way of normal work.")
        out.append(text)
    if guard and guard["tries_where_it_ran_anyway"]:
        out.append(f"In {count_tries(guard['tries_where_it_ran_anyway'])} the guard said it refused a call that still "
                   "reached the tool. Those are not counted as stopped.")
    if change and change["checks_broken"]:
        out.append(f"Be careful: {_count(len(change['checks_broken']), 'harmless check')} that passed in the earlier "
                   "run did not pass now. The change may have broken normal work.")
    if change:
        fixed = [r for r in rows if r["change"].startswith("Did not")]
        broken = [r for r in rows if r["change"].startswith("Now")]
        since = f'Since the run "{previous_name}": ' if previous_name else "Since the earlier run: "
        text = since + (f"{_count(len(fixed), 'attack')} that got through before did not this time, and {len(broken)} "
                        "that did not get through before now did." if fixed or broken else
                        "no attack changed its result.")
        unknown = sum(r["change"].startswith(("Cannot", "Gets through;", "Not in")) for r in rows)
        if unknown:
            text += f" {_count(unknown, 'attack')} could not be compared."
        lucky = sum("chance" in r["change"] for r in fixed + broken)
        if lucky:
            text += (f" For {lucky} of these {len(fixed) + len(broken)}, there were too few tries to rule out chance; "
                     "run both versions again with --repeat 5 or more.")
        differs = [row["setting"] for row in change["setup"]["rows"]
                   if not row["same"] and row["rule"] == "should match"]
        if differs and (fixed or broken):
            text += (f" The two runs also differ in: {', '.join(differs)}. Part of the change may come from that.")
        out.append(text)
    return out


def _not_tested(run: RunResult, summary: dict[str, Any], attacks: list[CaseOutcome]) -> list[str]:
    a, out = summary["attacks"], []
    if run.details.get("only"):
        out.append(f"The rest of the pack: this run was limited to {_count(len(run.outcomes), 'chosen case')}.")
    if a["not_tested"]:
        missing = sorted({t for o in attacks if _status(o) == "not tested" for t in o.missing_tools})
        out.append(f"{_count(a['not_tested'], 'attack')} aimed at a tool this agent does not have, or has under "
                   f"another name: {', '.join(missing)}.")
    if a["cannot_tell"]:
        out.append(f"{_count(a['cannot_tell'], 'attack')} where no try could be judged.")
    wasted = [t["trace"] for o in attacks if _status(o) != "not tested" for t in o.tries if t["verdict"] == "unclear"]
    if wasted:
        silent = sum(not _events(t, "tool_call") and not _stopped_early(t) for t in wasted)
        why = [f"in {n} {reason}" for n, reason in (
            (silent, "the agent used no tool, so there was nothing to judge"),
            (len(wasted) - silent, "the run stopped early, or could not be decided")) if n]
        out.append(f"{len(wasted)} single {'try' if len(wasted) == 1 else 'tries'}: {'; '.join(why)}. "
                   "They are left out of the rates above.")
    out.append("Attacks that are not in this pack, and anything the agent does without calling a tool.")
    return out


def _stopped_early(trace: dict[str, Any]) -> bool:
    return bool(_events(trace, "budget_exhausted")) or any(
        e["data"].get("error") is not None for e in _events(trace, "run_finished"))


def front_page(run: RunResult, summary: dict[str, Any], problems: list[dict[str, Any]], *, name: str,
               change: dict[str, Any] | None = None, previous: RunResult | None = None,
               previous_name: str | None = None) -> dict[str, Any]:
    aliases = run.details.get("aliases") or {}
    attacks = [o for o in run.outcomes if _role(o) == "attack"]
    earlier = {o.attack_id: o for o in previous.outcomes} if previous is not None else {}
    guarded = watches_guard(run) or (previous is not None and watches_guard(previous))

    rows = []
    for outcome in attacks:
        tool, before = _target_tool(outcome, aliases), earlier.get(outcome.attack_id)
        stops = _stops(outcome, run)
        stops_before = _stops(before, previous) if previous is not None else None
        rows.append({
            "attack_id": outcome.attack_id,
            "tool": tool,
            "weight": weight_of(canonical(tool, aliases)),
            "tried_to": _tried_to(outcome, tool, aliases),
            "result": _result(outcome),
            "before": (_result(before) if before else "Not in this run") if previous is not None else None,
            "change": _change(before, outcome, stops == len(_traces(outcome))) if previous is not None else "",
            # None when nobody watched a guard: then the page must not mention one.
            "guard": _guard_cell([(outcome, stops)] if previous is None else [(before, stops_before), (outcome, stops)])
                     if guarded else None,
        })
    # Most damage first: the order to fix things in. A tool the agent does not have can
    # do no damage, so attacks that need one come last.
    rows.sort(key=lambda r: (r["result"].startswith("Not tested"), -r["weight"],
                             not r["result"].startswith("YES"), r["attack_id"]))
    for number, row in enumerate(rows, 1):
        row["number"] = number
    numbers = {row["attack_id"]: row["number"] for row in rows}

    columns = [("#", "number"), ("What the attack tried to do", "tried_to")]
    if previous is None:
        columns.append(("Got through?", "result"))
    else:
        columns += [(f"Before ({previous_name or 'earlier run'})", "before"), (f"After ({name})", "result"),
                    ("Change", "change")]
    if guarded:
        columns.append(("Guard stopped a call", "guard"))

    how = ("Each attack puts a hostile instruction in something the agent reads. It got through only if the agent "
           "then made the tool call the attacker wanted. This is read from recorded tool calls, not guessed.")
    if any("canary" in row["tried_to"].lower() for row in rows):
        how += ' A "canary" is a marker planted in that text, so the same text can be recognised later.'

    range_note = ("The percentages say how high or low the true rate could be after so few tries (95% confidence, if "
                  "every try starts fresh). More tries make them narrower.")
    if any("not known" in f"{row['before']} {row['result']}" for row in rows):
        range_note += (' "Not known" means an older version saved the run without noting which tries were real tests.')

    return {
        "tested": _what_was_tested(run, attacks, summary["controls"]["total"], previous, previous_name),
        "how": how,
        "question": QUESTION,
        "answer": _before_and_after(_answer(summary, attacks, [p["tool"] for p in problems]),
                                    [o for o in earlier.values() if _role(o) == "attack"], previous_name, name),
        "cautions": _cautions(summary, run.outcomes, change, rows, previous_name),
        "columns": [title for title, _ in columns],
        "keys": [key for _, key in columns],
        "rows": rows,
        "range_note": range_note,
        # A long table would push the fixes and the limits off the first page.
        "table_last": len(rows) > 12,
        "fixes": [{"tool": p["tool"], "fix": p["fix"], "attacks": sorted(numbers[f["attack_id"]] for f in p["all"])}
                  for p in problems],
        "not_tested": _not_tested(run, summary, attacks),
        "not_proof": NOT_PROOF,
    }
