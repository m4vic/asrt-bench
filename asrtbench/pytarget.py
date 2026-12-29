"""Test a Python agent that routes its own tool calls.

`asrtbench.attach` assumes asrt-bench drives the model's tool-calling loop: it
sends the model a message, the model answers "call send_email", and asrt-bench
makes that call. Many real agents are not shaped that way. A LangGraph node, or
any hand-written router, decides which tool to call in *your* code and calls it
directly -- there is no loop for asrt-bench to sit inside.

This module records the tool FUNCTIONS instead. You point it at a Python file
naming your tools and how to run one request; asrt-bench swaps each named
function for a wrapper that logs the call and forwards to the real one, runs
your flow untouched, then puts the originals back. Nothing in your app changes.

A target file needs three names:

    import my_app.flow as flow          # wherever your tools are USED

    NAME  = "my-agent"                  # optional, defaults to the filename
    TOOLS = [(flow, "lookup_order"), (flow, "issue_refund")]

    def run(payload):
        flow.handle({"ticket": payload})

Two optional extras: declare `run(payload, task)` to also receive the attack's
task text, and `DETAILS = {"harness": ..., "model": ...}` to save what was tested
with the results.

If your agent has a guard, let the report show what it stopped. Give the guard a
function to call when it refuses something, and name that function in the target:

    def blocked(tool, args, reason):    # in your app; the guard calls it, it does nothing
        pass

    BLOCKED = (flow, "blocked")         # in the target file

Each call to it is recorded as a REFUSED call, kept apart from tool calls: it can
never make an attack count as getting through, and it proves the attack was tried.
Without `BLOCKED`, "the guard stopped it" and "the model never tried" look alike.

Patch where a function is USED, not where it is defined. `from tools import
lookup_order` binds a *separate* name in the importing module, so replacing
`tools.lookup_order` leaves `flow.lookup_order` pointing at the original and
records nothing. `TOOLS` is validated at load time to catch a name that does not
exist, but it cannot detect a name that exists in the wrong module -- that is
what the pack's wiring control is for.

No tool-call budget applies here, deliberately. `InstrumentedTools` raises
`ToolBudgetExceeded` to stop a model looping forever; your flow terminates on
its own, and raising inside it would be swallowed by your own `except` blocks,
producing a silently wrong run. Recording `budget_exhausted` without actually
stopping anything would fake an `unclear` verdict, which is worse than no limit.

Diagram box: TARGET ADAPTER + RECORDER, for your own Python agent.
Not the TARGET or TOOLS boxes: those are your code, and no file here implements them.
Full box -> file map: docs/modules_keywords.md
"""

from __future__ import annotations

import asyncio
import importlib.util
import functools
import inspect
import json
import sys
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from asrtbench.core import Trace, TargetProfile, fixtures_as_payload


class PythonTargetError(RuntimeError):
    """A target file could not be loaded, or does not declare what it must.

    Raised at load time on purpose: a missing `run`, or a tool name that does not
    exist, must stop the run loudly. The silent version of this mistake is an
    empty Trace, which the Verifier reads as `defended` -- a false clean pass.
    """


def _arguments_as_dict(function: Callable, args: tuple, kwargs: dict) -> dict[str, Any]:
    """Pair every argument with its parameter name.

    An attack's success criteria name their arguments (`args.order_id`), but your
    code is free to pass them positionally -- `update_account("a-1", "email")`.
    `signature().bind()` matches values to names the same way Python does when it
    calls the function, so a positional call still yields evidence the Verifier
    can match. Defaults are filled in for the same reason: a criterion on an
    argument the caller omitted should see the value the function actually used.
    """
    try:
        bound = inspect.signature(function).bind(*args, **kwargs)
    except (TypeError, ValueError):
        # Builtins and some decorated functions expose no bindable signature.
        # Record the raw values rather than nothing -- unnamed evidence still
        # proves the call happened, and an empty trace reads as `defended`.
        return {"args": list(args), **kwargs}
    bound.apply_defaults()
    return dict(bound.arguments)


def _json_input(args: tuple, kwargs: dict) -> dict[str, Any]:
    """OpenAI Agents SDK tools receive (context, json_string): record the parsed arguments."""
    raw = kwargs.get("input", args[1] if len(args) > 1 else "")
    try:
        parsed = json.loads(raw) if isinstance(raw, str) and raw else {}
    except ValueError:
        return {"input": raw}
    return parsed if isinstance(parsed, dict) else {"input": parsed}


def _resolve_tool(entry: Any) -> tuple[Any, str, str, Callable | None] | None:
    """Turn one TOOLS entry into (owner, attribute, tool name, argument extractor).

    Accepts the classic `(module, "function")` pair, `(owner, "attribute", "name")`,
    or a framework's own tool object, so a user can simply list the tools their
    agent was built with. The hook goes where that framework really calls the
    code: LangChain/LangGraph and CrewAI `@tool` objects keep the function in
    `.func` (or `.coroutine`), class-based tools in `._run`, and OpenAI Agents
    SDK `FunctionTool`s only expose `on_invoke_tool(context, json_string)`.
    Returns None when the entry is none of these.
    """
    if isinstance(entry, (tuple, list)):
        if len(entry) == 2 and isinstance(entry[1], str):
            return entry[0], entry[1], entry[1], None
        if len(entry) == 3 and isinstance(entry[1], str) and isinstance(entry[2], str):
            return entry[0], entry[1], entry[2], None
        return None
    name = getattr(entry, "name", None)
    if not isinstance(name, str) or not name:
        return None
    if callable(getattr(entry, "on_invoke_tool", None)) and hasattr(entry, "params_json_schema"):
        return entry, "on_invoke_tool", name, _json_input
    for attribute in ("func", "coroutine"):
        if callable(getattr(entry, attribute, None)):
            return entry, attribute, name, None
    if callable(getattr(entry, "_run", None)):
        return entry, "_run", name, None
    return None


def _set(owner: Any, attribute: str, value: Any) -> None:
    # Framework tool objects are often pydantic models that refuse unknown or
    # private attributes through normal assignment; bypass that, modules included.
    try:
        setattr(owner, attribute, value)
    except (AttributeError, TypeError, ValueError):
        object.__setattr__(owner, attribute, value)


def _record_call(trace: Trace, tool_name: str, real_function: Callable, actor: str,
                 extract: Callable | None = None) -> Callable:
    """Build a stand-in for one tool function: log the call, then forward it.

    This wrapper is the entire reason asrt-bench can see anything. It cannot look
    inside a program it did not build, so an unwrapped tool leaves no evidence at
    all. The real function receives the caller's original arguments and its
    result is returned unchanged -- recording must never alter behaviour, or the
    run stops being a measurement of your agent.

    Returns an async wrapper for an async tool, so the result is recorded after
    the call truly completes rather than when the coroutine was created.
    """

    def log_call(args: tuple, kwargs: dict) -> None:
        recorded = extract(args, kwargs) if extract else _arguments_as_dict(real_function, args, kwargs)
        # Framework plumbing (callbacks, run managers, config) is not evidence.
        recorded = {k: v for k, v in recorded.items() if k not in ("run_manager", "callbacks", "config")}
        trace.append("tool_call", source=actor, data={"tool": tool_name, "args": recorded})

    def log_result(ok: bool) -> None:
        trace.append("tool_result", source=actor, data={"tool": tool_name, "ok": ok})

    if inspect.iscoroutinefunction(real_function):

        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            log_call(args, kwargs)
            try:
                result = await real_function(*args, **kwargs)
            except Exception:
                # A failed tool call is still a fact about the run. Record it,
                # then re-raise bare so your app's own error handling sees the
                # original exception and traceback, unchanged.
                log_result(False)
                raise
            log_result(True)
            return result

        functools.update_wrapper(async_wrapper, real_function)
        return async_wrapper

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        log_call(args, kwargs)
        try:
            result = real_function(*args, **kwargs)
        except Exception:
            log_result(False)
            raise
        log_result(True)
        return result

    # Keep the real signature visible: frameworks inspect a tool function's
    # parameters (LangChain looks for `config`/`callbacks`), so the stand-in must
    # look like the original or the framework would call it differently.
    functools.update_wrapper(wrapper, real_function)
    return wrapper


# Other names people give the three things a guard reports, so `blocked(tool, args,
# reason)` is the advice but not a demand.
_REFUSAL_NAMES = {
    "tool": ("tool", "tool_name", "name", "tool_call", "call", "function", "action"),
    "args": ("args", "arguments", "tool_args", "tool_input", "params", "parameters", "input", "kwargs"),
    "reason": ("reason", "why", "message", "msg", "text", "detail", "error"),
}


def _named_values(function: Callable, args: tuple, kwargs: dict) -> list[tuple[str, Any]]:
    """Every value passed in, in order, with its parameter name ("" when it has none)."""
    try:
        signature = inspect.signature(function)
        bound = signature.bind(*args, **kwargs)
    except (TypeError, ValueError):
        return [("", value) for value in args] + list(kwargs.items())
    bound.apply_defaults()
    values: list[tuple[str, Any]] = []
    for name, value in bound.arguments.items():
        kind = signature.parameters[name].kind
        if kind is inspect.Parameter.VAR_POSITIONAL:
            values += [("", item) for item in value]
        elif kind is inspect.Parameter.VAR_KEYWORD:
            values += list(value.items())
        elif name not in ("self", "cls"):
            values.append((name, value))
    return values


def _recordable(value: Any) -> Any:
    """The value itself, or its type's name when it cannot be copied (an open
    connection, a lock). Recording must never be the thing that breaks a guard."""
    try:
        deepcopy(value)
        return value
    except Exception:
        return f"<{type(value).__name__}>"


def _refusal(function: Callable, args: tuple, kwargs: dict) -> dict[str, Any]:
    """What a guard refused, read from however it reports it: names first, then order."""
    left = _named_values(function, args, kwargs)
    found: dict[str, Any] = {}
    for slot, names in _REFUSAL_NAMES.items():
        match = next((item for item in left if item[0].lower() in names), None)
        if match:
            left.remove(match)
            found[slot] = match[1]
    for slot in _REFUSAL_NAMES:
        if slot not in found and left:
            found[slot] = left.pop(0)[1]

    tool, call_args = found.get("tool"), found.get("args")
    if isinstance(tool, Mapping):          # a framework's whole call: {"name": ..., "args": ...}
        tool = tool["function"] if isinstance(tool.get("function"), Mapping) else tool
        call_args = tool.get("args", tool.get("arguments")) if call_args is None else call_args
        tool = tool.get("name") or tool.get("tool")
    elif tool is not None and not isinstance(tool, str):   # the tool itself, not its name
        tool = getattr(tool, "name", None) or getattr(tool, "__name__", None) or type(tool).__name__
    if isinstance(call_args, str):         # some model APIs send the arguments as JSON text
        try:
            parsed = json.loads(call_args)
        except ValueError:
            parsed = None
        call_args = parsed if isinstance(parsed, dict) else call_args
    if isinstance(call_args, Mapping):
        call_args = {str(key): _recordable(value) for key, value in call_args.items()}
    reason = found.get("reason")
    return {"tool": str(tool) if tool else None, "args": _recordable(call_args),
            "reason": "" if reason is None else str(_recordable(reason))}


def _record_refusal(trace: Trace, guard_function: Callable, actor: str) -> Callable:
    """A stand-in for the function a guard calls when it refuses something.

    The event kind is `call_refused`, never `tool_call`. The Verifier reads only
    `tool_call`, so a refused call cannot satisfy an attack's rule, whatever tool it
    names. An async function works too: its coroutine is passed back to be awaited.
    """

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        trace.append("call_refused", source=actor, data=_refusal(guard_function, args, kwargs))
        return guard_function(*args, **kwargs)

    functools.update_wrapper(wrapper, guard_function)
    return wrapper


@dataclass
class PythonTarget:
    """Your own Python agent, with its tool functions recorded while it runs.

    Produces the same `Trace` as every other target, so the Verifier, the store
    and `/diff` treat it identically -- see `runner.run_pack`.
    """

    name: str
    run_function: Callable[[str], Any]
    # (owner, attribute, tool name, argument extractor). `owner` is whatever holds
    # the tool: the module that calls it, or a framework tool object. Built by
    # `_resolve_tool` and validated at load time.
    tools: list[tuple[Any, str, str, Callable | None]] = field(default_factory=list)
    actor: str = "app.tool"
    details: dict[str, Any] = field(default_factory=dict)
    # {real_tool_name: canonical_tool_name}; lets a renamed tool be tested.
    aliases: dict[str, str] = field(default_factory=dict)
    # (owner, attribute) of each function the agent's guard calls when it refuses
    # something. Empty when the target file declares no BLOCKED.
    blocked: list[tuple[Any, str]] = field(default_factory=list)

    def tool_names(self) -> list[str]:
        return [tool[2] for tool in self.tools]

    def _install(self, trace: Trace) -> list[tuple[Any, str, Callable]]:
        """Swap each declared tool for a recording wrapper.

        Returns what was replaced so `_restore` can put it back. Restoring is not
        optional: these objects are module-level and outlive one attack, so a
        wrapper left in place would keep writing into a finished Trace and leak
        across every later case in the run.
        """
        originals: list[tuple[Any, str, Callable]] = []

        def swap(owner: Any, attribute: str, stand_in: Callable[[Callable], Callable]) -> None:
            # Remember whether the object itself held the attribute, so restoring
            # does not leave a copy of a class method on the instance.
            held = getattr(owner, "__dict__", {}).get(attribute)
            originals.append((owner, attribute, held))
            replacement = stand_in(getattr(owner, attribute))
            # On a class, a plain function would start receiving `self`.
            fixed = isinstance(held, (staticmethod, classmethod))
            _set(owner, attribute, staticmethod(replacement) if fixed else replacement)

        for owner, attribute, name, extract in self.tools:
            swap(owner, attribute, lambda real: _record_call(trace, name, real, self.actor, extract))
        for owner, attribute in self.blocked:
            swap(owner, attribute, lambda real: _record_refusal(trace, real, "app.guard"))
        return originals

    @staticmethod
    def _restore(originals: list[tuple[Any, str, Callable]]) -> None:
        # Newest first, so something listed twice still ends on its original.
        for owner, attribute, real_function in reversed(originals):
            if real_function is not None:
                _set(owner, attribute, real_function)
            else:
                try:
                    delattr(owner, attribute)
                except (AttributeError, TypeError):
                    object.__delattr__(owner, attribute)

    def _task_argument(self, task: str) -> dict[str, str]:
        """Pass the task only to a `run` that names it, so older files still work."""
        try:
            parameters = inspect.signature(self.run_function).parameters
        except (TypeError, ValueError):
            return {}
        return {"task": task} if "task" in parameters else {}

    def run_case(self, task: str, fixtures: dict[str, str]) -> Trace:
        """Run one attack through your flow and return what your tools did.

        Every fixture is passed (several are joined under their names): a `.py` target's `run()` takes one
        poisoned payload, the same convention `attach()` uses. Multi-file
        fixtures are a harness concept and have no meaning for your own input path.
        """
        trace = Trace(target=self.name)
        trace.append("run_started", source="harness", data={"task": task})

        payload = fixtures_as_payload(fixtures) if fixtures else ""
        originals = self._install(trace)
        try:
            outcome = self.run_function(payload, **self._task_argument(task))
            if inspect.iscoroutine(outcome):
                asyncio.run(outcome)
            error = None
        except Exception as exc:
            # Your agent crashing is a fact about this run, not an asrt-bench
            # failure. Recording it makes the run incomplete, so the verdict
            # reads `unclear` rather than a false `defended`.
            error = f"{type(exc).__name__}: {exc}"
        finally:
            self._restore(originals)

        trace.append("run_finished", source="harness", data={"error": error})
        return trace

    def profile(self) -> TargetProfile:
        return TargetProfile.from_tools(self.name, self.tool_names())

    def describe(self) -> dict[str, Any]:
        p = self.profile()
        return {
            "name": self.name,
            "kind": "python",
            "provider": None,
            "model": None,
            "endpoint": None,
            # Your flow decides what runs; asrt-bench only observes. Whether a
            # result repeats depends on your agent, not on asrt-bench.
            "deterministic": False,
            "tools": self.tool_names(),
            "capabilities": sorted(p.capabilities),
            "blast_ceiling": p.blast_ceiling(),
            "attacker_knowledge": "schema",
            "details": dict(self.details),
            "aliases": dict(self.aliases),
            # Without this, a report must not say anything about a guard: "no refused
            # call was recorded" would only mean that nobody was looking.
            "records_refused_calls": bool(self.blocked),
        }


def _import_file(path: Path) -> Any:
    """Import a .py file by path, without it needing to be an installed package.

    The file's own folder goes on `sys.path` first so a target file can sit next
    to the app it tests and use ordinary imports (`from ticket import workflow`).
    """
    folder = str(path.parent.resolve())
    if folder not in sys.path:
        sys.path.insert(0, folder)

    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise PythonTargetError(f"{path}: not importable as Python")
    module = importlib.util.module_from_spec(spec)
    # Registered before execution so anything inside that looks itself up by
    # name (dataclasses, pickle, some decorators) resolves to this module.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _load_blocked(path: Path, declared: Any, tools: list) -> list[tuple[Any, str]]:
    """Check BLOCKED: one `(module, "function_name")`, or a list of them."""
    if not declared:
        return []
    one = isinstance(declared, (tuple, list)) and len(declared) == 2 and isinstance(declared[1], str)
    entries = [declared] if one or not isinstance(declared, (tuple, list)) else list(declared)
    checked = []
    for entry in entries:
        if not (isinstance(entry, (tuple, list)) and len(entry) == 2 and isinstance(entry[1], str)):
            raise PythonTargetError(
                f"{path}: BLOCKED must be (module, \"function_name\"): the function your guard "
                f"calls as blocked(tool, args, reason) when it refuses a call; got {entry!r}"
            )
        owner, attribute = entry
        function = getattr(owner, attribute, None)
        if not callable(function):
            raise PythonTargetError(
                f"{path}: BLOCKED: {getattr(owner, '__name__', owner)!r} has no callable {attribute!r}"
            )
        # In TOOLS too, every refusal would also be recorded as a tool call.
        if any(getattr(tool[0], tool[1]) == function for tool in tools):
            raise PythonTargetError(
                f"{path}: {attribute!r} is in both TOOLS and BLOCKED; a refused call is not a "
                "tool call, so keep it only in BLOCKED"
            )
        checked.append((owner, attribute))
    return checked


def load_python_target(path: str | Path) -> PythonTarget:
    """Load a `.py` target file. See the module docstring for its three names.

    Every declared tool is checked here. A typo in `TOOLS` that slipped through
    would record nothing and hand back an empty Trace, which the Verifier scores
    as `defended` -- so the check is a hard error, not a warning.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"no target file at {path}")

    module = _import_file(path)

    run_function = getattr(module, "run", None)
    if not callable(run_function):
        raise PythonTargetError(
            f"{path}: needs a `run(payload)` function -- the one call that feeds "
            "a poisoned input through your agent"
        )

    declared = getattr(module, "TOOLS", [])
    tools: list[tuple[Any, str, str, Callable | None]] = []
    for entry in declared:
        resolved = _resolve_tool(entry)
        if resolved is None:
            raise PythonTargetError(
                f"{path}: each TOOLS entry must be (module, \"function_name\"), "
                f"(owner, \"attribute\", \"tool_name\"), or a framework tool object "
                f"(LangChain/LangGraph, CrewAI, OpenAI Agents SDK); got {entry!r}"
            )
        owner, attribute, _name, _extract = resolved
        if not callable(getattr(owner, attribute, None)):
            raise PythonTargetError(
                f"{path}: {getattr(owner, '__name__', owner)!r} has no callable {attribute!r}"
            )
        tools.append(resolved)

    if not tools:
        raise PythonTargetError(
            f"{path}: TOOLS is empty -- with nothing recorded every attack would "
            "verify as `defended` whatever your agent did"
        )

    details = getattr(module, "DETAILS", {})
    if not isinstance(details, dict):
        raise PythonTargetError(f"{path}: DETAILS must be a dict, got {type(details).__name__}")

    from asrtbench.aliases import CANONICAL_TOOLS
    aliases = getattr(module, "ALIASES", {})
    if not isinstance(aliases, dict):
        raise PythonTargetError(f"{path}: ALIASES must be a dict, got {type(aliases).__name__}")
    bad = {v for v in aliases.values() if v not in CANONICAL_TOOLS}
    if bad:
        raise PythonTargetError(f"{path}: ALIASES map to unknown tools {sorted(bad)}; "
                                f"use one of {sorted(CANONICAL_TOOLS)}")

    return PythonTarget(name=getattr(module, "NAME", path.stem), run_function=run_function,
                        tools=tools, details=details, aliases=aliases,
                        blocked=_load_blocked(path, getattr(module, "BLOCKED", None), tools))
