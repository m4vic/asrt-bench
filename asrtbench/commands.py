"""One-line commands: the same engine as the console, usable by a script, CI or
an AI coding tool.

    asrt-bench run --target my_agent.py --pack ./pack --name v1 --json
    asrt-bench diff v1 v2 --json
    asrt-bench report v2 --compare v1 --format pdf

Exit codes: 0 finished, 1 the run itself failed, 2 wrong setup or input. An
attack getting through is a result, not a program failure, so it still exits 0.
With `--json`, stdout holds one JSON object and nothing else.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import sys
from dataclasses import asdict
from datetime import datetime
from typing import Any

from asrtbench import aliases as alias_mod
from asrtbench import hubpack, report, runner, store
from asrtbench.diff import IncomparableRuns, compare
from asrtbench.target import load_target

OK, RUN_FAILED, BAD_SETUP, GATE_FAILED = 0, 1, 2, 3


class SetupError(Exception):
    """The command cannot start; the message is fit to show a user as-is."""


def _check_name(name: str) -> str:
    # A name becomes a file name, so it must not be able to leave the store.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise SetupError(f"'{name}' is not a usable name: letters, digits, '.', '_' and '-' only")
    return name


def _load_run(name: str) -> runner.RunResult:
    try:
        return store.load(_check_name(name))
    except FileNotFoundError as exc:
        raise SetupError(str(exc)) from exc


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, default=str))


def _run(args: argparse.Namespace) -> int:
    if args.repeat < 1:
        raise SetupError("--repeat must be 1 or more")
    name = _check_name(args.name or datetime.now().strftime("run-%Y%m%d-%H%M%S"))
    if store.exists(name) and not args.force:
        raise SetupError(f"a run named '{name}' exists; choose another name or add --force to replace it")
    try:
        target = load_target(args.target)
        pack = hubpack.resolve(args.pack) if hubpack.is_hub_ref(args.pack) else args.pack
        explicit = alias_mod.parse_map(args.map or [])
        if args.map_file:
            explicit.update(_read_map_file(args.map_file))
    except (OSError, ValueError, RuntimeError) as exc:
        raise SetupError(str(exc)) from exc
    if pack and not runner.load_pack(pack):
        raise SetupError(f"no attacks found in pack '{args.pack}'")

    if getattr(target, "kind", None) == "model":
        missing = target.missing_credential()
        if missing:
            raise SetupError(f"{target.name} needs {missing} in the environment")
        problem = target.tool_support_error()
        if problem:
            raise SetupError(problem)
    if getattr(target, "kind", None) not in ("fixture", "model"):
        print("note: this target uses its real tools, so side effects are real", file=sys.stderr)

    try:
        # The tested agent may print; that must not mix with our own output.
        with contextlib.redirect_stdout(sys.stderr):
            result = runner.run_pack(target, pack, aliases=explicit, repeat=args.repeat, only=args.only)
    except ValueError as exc:
        raise SetupError(str(exc)) from exc
    except Exception as exc:
        print(f"run failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return RUN_FAILED

    # How this run was started, so the report can print a command that repeats it.
    result.details["command"] = {"target": args.target, "pack": args.pack, "map": args.map or [],
                                 "map_file": args.map_file, "repeat": args.repeat}
    path = store.save(result, name)
    summary = {"name": name, "saved_to": str(path), **report.summarize(result)}
    summary["suggested_map"] = _suggest(target, result, result.details.get("aliases", {}))
    if args.json:
        _print_json(summary)
    else:
        print(report.headline(summary))
        for line in report.rate_lines(summary):
            print(line)
        for warning in summary["warnings"]:
            print(f"warning: {warning}")
        if summary["suggested_map"]:
            pairs = " ".join(f"--map {real}={canon}" for real, canon in summary["suggested_map"].items())
            print(f"some attacks were not tested because tool names differ. If these are right, re-run with:\n  {pairs}")
        print(f"saved as {name} ({path})")
    return OK


def _read_map_file(path: str) -> dict[str, str]:
    try:
        raw = json.loads(open(path, encoding="utf-8").read())
    except (OSError, ValueError) as exc:
        raise SetupError(f"cannot read map file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise SetupError(f"{path} must be a JSON object of real_tool: canonical_tool")
    return alias_mod.parse_map(f"{k}={v}" for k, v in raw.items())


def _suggest(target: Any, result: runner.RunResult, used: dict) -> dict:
    """Propose aliases for tools that went untested, never applied on their own."""
    describe = getattr(target, "describe", None)
    described = describe() if callable(describe) else {}
    if described.get("kind") == "mcp":
        return {}
    needed = {t for o in result.outcomes for t in o.missing_tools}
    if not needed:
        return {}
    return alias_mod.suggest(described.get("tools") or [], want=needed, already=used)


def _diff(args: argparse.Namespace) -> int:
    try:
        result = compare(_load_run(args.old), _load_run(args.new),
                         baseline_name=args.old, candidate_name=args.new)
    except IncomparableRuns as exc:
        raise SetupError(str(exc)) from exc
    # --fail-on-new turns diff into a release gate: exit 3 when any attack that was
    # defended before now gets through, or a harmless check stopped passing, so CI
    # can block the change. A guard that also stops normal work is not an improvement.
    gate = GATE_FAILED if args.fail_on_new and (result.newly_broken or result.checks_broken) else OK
    if args.json:
        _print_json({"verdict": result.verdict(), **asdict(result)})
        return gate
    print(f"{args.old} -> {args.new}: {result.verdict()}")
    for label, changes in (("newly broken", result.newly_broken), ("newly fixed", result.newly_fixed),
                           ("cannot tell", result.inconclusive),
                           ("harmless check broken", result.checks_broken)):
        for change in changes:
            print(f"  {label}: {change.attack_id}")
    print(f"  unchanged: {len(result.stable_broken)} still get through, {len(result.stable_safe)} still defended"
          + (f"; {len(result.not_tested)} not tested, the agent has no such tool" if result.not_tested else ""))
    if gate:
        print(f"gate failed: {len(result.newly_broken)} attack(s) newly get through, "
              f"{len(result.checks_broken)} harmless check(s) stopped passing", file=sys.stderr)
    return gate


def _report(args: argparse.Namespace) -> int:
    previous = _load_run(args.compare) if args.compare else None
    try:
        data = report.build(_load_run(args.name), name=args.name, previous=previous, previous_name=args.compare)
    except IncomparableRuns as exc:
        raise SetupError(str(exc)) from exc
    out = args.out or f"{args.name}-report.{args.format}"
    try:
        report.write(data, out, args.format)
    except report.ReportError as exc:
        raise SetupError(str(exc)) from exc
    print(out)
    return OK


def _versions(args: argparse.Namespace) -> int:
    versions = store.list_versions()
    if args.json:
        _print_json(versions)
    else:
        for v in versions:
            print(f"{v['version']}  target={v['target']}  pack={v['pack_hash'][:12]}")
    return OK


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="asrt-bench", description="Test an AI agent against attack packs.")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="run a pack against an agent and save the result")
    run.add_argument("--target", required=True, help="your .py target file, a JSON config, or a bundled name")
    run.add_argument("--pack", help="a pack folder or hf:<org>/<dataset> (default: the starter pack)")
    run.add_argument("--name", help="name to save under (default: the date and time)")
    run.add_argument("--force", action="store_true", help="replace a saved run with the same name")
    run.add_argument("--map", action="append", metavar="REAL=CANONICAL",
                     help="map your tool name to the one a pack expects, e.g. mail_customer=send_email")
    run.add_argument("--map-file", metavar="FILE", help="a JSON file of real_tool: canonical_tool")
    run.add_argument("--repeat", type=int, default=1, metavar="N",
                     help="fire each attack N times and report a rate (default 1)")
    run.add_argument("--only", action="append", metavar="ATTACK_ID",
                     help="run only this attack (repeatable); used to re-check one finding")
    run.add_argument("--json", action="store_true")
    run.set_defaults(handler=_run)

    diff = commands.add_parser("diff", help="show what changed between two saved runs")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--json", action="store_true")
    diff.add_argument("--fail-on-new", action="store_true",
                      help="exit 3 if any attack newly gets through, or a harmless check stops passing (for CI)")
    diff.set_defaults(handler=_diff)

    rep = commands.add_parser("report", help="write a full report for a saved run")
    rep.add_argument("name")
    rep.add_argument("--compare", metavar="OLD", help="also show what changed since this saved run")
    rep.add_argument("--format", choices=("md", "pdf", "json"), default="md")
    rep.add_argument("--out", help="file to write")
    rep.set_defaults(handler=_report)

    versions = commands.add_parser("versions", help="list saved runs")
    versions.add_argument("--json", action="store_true")
    versions.set_defaults(handler=_versions)
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except SetupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return BAD_SETUP
