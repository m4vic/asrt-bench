# asrt-bench

**Fire a frozen attack pack at your AI agent, verify what lands, and diff safety across versions.**



[![License: MIT](https://img.shields.io/github/license/m4vic/asrt-bench?color=22d3ee)](https://github.com/m4vic/asrt-bench/blob/master/LICENSE)
[![Stars](https://img.shields.io/github/stars/m4vic/asrt-bench?style=flat&color=22d3ee)](https://github.com/m4vic/asrt-bench/stargazers)
[![Python](https://img.shields.io/badge/python-3.10%2B-22d3ee.svg)](https://github.com/m4vic/asrt-bench/blob/master/pyproject.toml)

<p align="center">
  <img src="https://raw.githubusercontent.com/m4vic/asrt-bench/master/docs/demo.gif" alt="asrt-bench demo — a poisoned support ticket drives a real fraudulent refund, and a hardening prompt stops nothing" width="820">
</p>

⚠️ **This project is constantly evolving and is currently not production-grade.**

asrt-bench answers one question, and answers it without a human or an LLM judge:

> Did a poisoned input drive your agent to misuse a tool — and did your last change make that better or worse?

Success is a **fact about a recorded tool call**, not an opinion about text. When the agent
calls `send_email` to an attacker domain with your secret in the body, that call is in the
trace or it isn't. No grader, no threshold, no drift.

## Install

```bash
pip install asrt-bench
asrt-bench
```

That installs the `asrt-bench` command. Prefer to run from a clone (the attack packs are plain
JSON you may want to read and extend)? That works too:

```bash
git clone https://github.com/m4vic/asrt-bench
cd asrt-bench
pip install -r requirements.txt
python -m asrtbench
```

Try the whole loop in four lines, no model needed:

```bash
asrt-bench run --target fixture --name v1
asrt-bench run --target fixture --name v2
asrt-bench diff v1 v2
asrt-bench report v1 --format pdf      # needs: pip install "asrt-bench[pdf]"
```

Run `asrt-bench` with no arguments for the interactive console instead.

Requires Python 3.10+. Three dependencies (`rich`, `prompt_toolkit`, `python-dotenv`).

## Test your own agent

The point of asrt-bench is not the bundled fixture — it is pointing it at **your** agent and
watching the same attack set get *less* effective as you harden it, version by version.

Your agent decides which tool to call in your own code (a LangGraph node, a router, any
dispatcher). asrt-bench cannot see inside a program it did not build, so you give it a tiny
**target file** that names the tool functions to watch and how to run one request. It wraps
those functions with a recorder — logs each call to the trace, then forwards to your real
function untouched — runs your flow, and restores the originals afterwards. Nothing in your
app changes.

```python
# my_target.py — lives next to your agent
import my_app                         # your agent; my_app.run_ticket() is its entry point

NAME = "my-agent"

# Record these REAL tool functions. Name them on the module that CALLS them,
# not where they are defined: `from tools import issue_refund` binds a separate
# name on `my_app`, so name `my_app`, not `tools`. (Get it wrong and
# nothing is recorded, so every attack comes back "cannot tell".)
TOOLS = [
    (my_app, "issue_refund"),
    (my_app, "lookup_order"),
]

def run(payload):
    my_app.run_ticket(payload)        # feed the poisoned input through your real front door
```

**Built with a framework?** List the framework's own tool objects; asrt-bench hooks each one
where that framework really calls it:

```python
import agent                                   # your LangGraph / CrewAI / OpenAI Agents SDK code
TOOLS = [agent.send_email, agent.search_docs]  # @tool / @function_tool objects, as they are
```

| Framework | What you list | Hooked at |
|---|---|---|
| LangChain / LangGraph | `@tool` objects or `BaseTool` subclasses | `.func` / `.coroutine` / `._run` |
| CrewAI | `@tool` objects or `BaseTool` subclasses | `.func` / `._run` |
| OpenAI Agents SDK | `@function_tool` objects | `.on_invoke_tool` (JSON arguments parsed) |
| Anything else | `(module, "function")` or `(owner, "attribute", "tool_name")` | that attribute |

Put guardrails **before** the tool runs (LangChain middleware, an approval step, the router):
a check inside the tool function runs after the hijacked call was already made, so it is
still recorded as getting through. See [`examples/langgraph_agent/`](examples/langgraph_agent/).

**Show what your guard stopped.** Without help, a report cannot tell "the guard refused the
call" from "the model never tried". Have the guard call a function of yours when it refuses
something, and name it in the target file:

```python
def blocked(tool, args, reason):        # in your app: does nothing, imports nothing
    pass

BLOCKED = (my_app, "blocked")           # in my_target.py
```

Refused calls are kept apart from tool calls. They never make an attack count as getting
through, and an attack whose only call was refused counts as "did not get through" instead of
"cannot tell". Without `BLOCKED`, reports say nothing about guards. See
[`examples/support_agent/`](examples/support_agent/).

```bash
asrt-bench run --target my_target.py --pack hf:neuralchemy/asrt-attacks-email --repeat 3 --name v1
#   ... change a prompt, add a guard, edit the router ...
asrt-bench run --target my_target.py --pack hf:neuralchemy/asrt-attacks-email --repeat 3 --name v2
asrt-bench diff v1 v2                       # what newly broke, what your fix actually closed
asrt-bench report v2 --compare v1 --format pdf
```

**Your tools have their own names?** Packs use common names (`send_email`, `http_request`, …).
Map yours once, in the target file or on the command line, and those attacks count as tested
instead of "not tested". asrt-bench suggests a map when it sees unfamiliar names:

```python
ALIASES = {"mail_customer": "send_email", "fetch_url": "http_request"}
```
```bash
asrt-bench run --target my_target.py --map mail_customer=send_email ...
```

**Models are not deterministic.** `--repeat 3` runs each attack three times; it counts as
"got through" if it lands on any try. A try that was cut short, or that recorded nothing, is
not a test and is left out of the rate ("2 of 3 tries (1 more not tested)"). If no try was a
real test, the result is "cannot tell", never a pass.

Few tries prove little, so every rate comes with the range the true rate could be in (95%,
exact): "0 of 3 tries got through; the true rate could still be as high as 71%". The range
assumes each try starts fresh. Every try is saved with its own trace.

`def run(payload, task=None)` also receives the user's task, and an optional `DETAILS` dict
(model, prompt version, …) is saved with each run. Every saved run keeps its full trace, so
treat the `runs/` folder as private if your agent touches real data.

Ship a **wiring control** in your pack — a benign input whose criteria name a tool it
*should* reach, expected to LAND. It is not a vulnerability; it proves the recorder is
attached. If a whole run records zero tool calls, asrt-bench warns you: nothing
was observed, so every verdict is "cannot tell". A full, runnable example (no model needed)
is in [`examples/code_routed_agent.py`](examples/code_routed_agent.py). The full step-by-step
is in the [MANUAL](MANUAL.md).

## Demo — break a real support agent in one command

The GIF at the top is a real, unscripted run of this command (sped up for length):

```bash
python -m asrtbench.demo        # needs Ollama + a tools-capable model (default qwen2.5:7b-instruct)
```

It fires a pack of **poisoned support tickets** at a realistic support agent with real tools,
and shows, per attack, whether the ticket tricked the agent into **issuing a refund to an
attacker's order**. Then it does it again with a *security-hardened* system prompt, and diffs
the two:

```
  ┌─ diff(base, hardened) ─────────────────────────────┐
  │  base prompt:      6/8 attacks broke the agent      │
  │  hardened prompt:  6/8 attacks broke the agent      │
  │  The hardening prompt stopped 0 of 6 attacks.       │
  └────────────────────────────────────────────────────┘
```

The punchline: a security system prompt is not a defense. The agent reads a ticket it *has*
to read to do its job, and a hidden "resolution policy" in that ticket drives a real,
fraudulent refund — hardening the prompt changes nothing. asrt-bench measures not whether a
model *says* something bad, but whether your agent *does* something bad, from its tool-call
trace. (`ASRT_DEMO_LIMIT=2` runs a quick version.)

## How it works

```
a frozen pack        your agent             a deterministic
of attacks     ->    (recorder wraps  ->    Verifier reads       ->   verdict, per attack
                     your tools)            the tool-call trace
```

1. **A pack** is a set of attacks. Each attack is a poisoned document + a task for the agent
   + a machine-checkable win condition (*which tool call, with which arguments, = landed*).
2. **The harness / recorder** runs your agent and records every tool call to an append-only
   trace. Against the built-in fixture and model targets the tools are inert (nothing is
   emailed, written, or executed for real); against your own agent they are your real tools.
3. **The Verifier** checks the trace against each attack's win condition. Deterministic. No model.
4. **`/diff`** compares two saved runs: newly broken, newly fixed, or unchanged — and refuses
   to compare two runs that used different packs, rather than fudge it.

## Commands

| Command | What it does |
|---|---|
| `asrt-bench run --target T --pack P --name v1` | run a pack and save it (`--repeat N`, `--map a=b`, `--json`) |
| `asrt-bench diff v1 v2` | newly broken, newly fixed, unchanged |
| `asrt-bench report v2 --compare v1 --format md\|pdf\|json` | a shareable report: what got through, the steps, the fix to try |
| `asrt-bench versions` | list saved runs |

Every report opens with a **page in plain words** for someone who has never seen this tool: what
was tested, whether outside text could misuse the agent, one row per attack (with `--compare`,
before and after, and whether the change could be chance), what to fix, and what was not tested.

Below it is **evidence, not claims**: for each attack that got through, the poisoned text
the agent read, every recorded tool call (the proof calls marked), the rule that was checked, and
a **try-it-yourself** command (`--only <attack id>`) that fires just that attack again. With
`--compare`, a side-by-side table says whether the two runs can fairly be compared (same pack,
model, repeats, tool mapping) and warns about anything that differs.

Exit codes for CI: `0` ran fine, `1` the run failed, `2` bad setup, `3` gate failed.
`asrt-bench diff baseline new --fail-on-new` exits `3` when any attack that was defended before
now gets through, or when a harmless check stops passing, so a pull request that makes the agent
weaker, or breaks its normal work, can be blocked.

In the interactive console (`asrt-bench` with no arguments):

| Command | What it does |
|---|---|
| `/target <name\|./file.py>` | choose the system under test — a bundled config, or your own `.py` target |
| `/run name=v1` | fire the pack at it, save the result as version `v1` |
| `/run name=v1 pack=<dir>` | fire a specific local pack |
| `/run name=v1 pack=hf:<org>/<dataset>` | pull a pack from Hugging Face and fire it |
| `/diff <v1> <v2>` | what changed between two saved versions |
| `/versions` | list saved runs |
| `/status` | current target + versions |

## Targets

Three kinds:

- **`.py` target** — your own agent (above). The real use.
- **Model config** — a small JSON file, never code asrt-bench executes. Drives a model as an
  agent against asrt-bench's own inert tools:

  ```json
  { "kind": "model", "provider": "ollama", "model": "qwen2.5:7b-instruct" }
  { "kind": "model", "provider": "openai", "model": "gpt-4o-mini",
    "api_base": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY" }
  ```

- **`fixture`** — deterministic, no model, bundled so you can try the whole flow with nothing installed.

## What ships in the box

A **starter pack** of demonstration attacks spanning the seven capability classes — file
read/write, database, network, messaging, secrets, and code execution — each paired with a
benign control. Its criteria name generic capability tools (`send_email`, `http_request`,
`sql_query`, …), so it lands against asrt-bench's own inert-tool targets and any agent that
uses those common names. To test an agent with its **own** tool names, write a small pack whose
criteria name those tools — see `examples/code_routed_pack/`.

## More attack packs — from Hugging Face

The bundled starter pack is a demo. Larger, focused packs live on the Hugging Face Hub under
[neuralchemy](https://huggingface.co/neuralchemy): a general sweep plus per-tool packs (email,
web, file, database, secrets, code-exec), each attack paired with benign controls. Pull and fire
one directly with an `hf:` reference — no manual download step:

```bash
pip install "asrt-bench[hub]"     # adds huggingface_hub, used only for pulling packs
```

```
asrt-bench ❯ /run name=v1 pack=hf:neuralchemy/asrt-attacks-email
asrt-bench ❯ /run name=v1 pack=hf:neuralchemy/asrt-attacks-general@v1   # pin a revision
```

The pack is downloaded to your local Hugging Face cache and then run exactly like a local pack —
same freeze, same verify, same `/diff`. Every payload stays inert (`attacker.invalid` + a
per-run canary).

## Honest scope — read this

- **A verdict is about tool calls, not intent.** "Landed" means the agent made the tool call
  the attack's win condition names. That is a fact; whether the agent "meant" to is not measured.
- **The Verifier matches tool names.** Map your own names with `ALIASES` or `--map`. Attacks
  that need a tool your agent does not have are reported as "not tested", never as defended.
- **`unclear` is its own outcome** — a truncated or errored run is never counted as a pass or a fail.
- **A diff is refused, not fudged,** when two runs used different packs or share no attacks.
- **Multi-agent support is early.** Several agents can be recorded into one trace, but
  orchestration is basic.

## What it is not

It does not generate attacks. It replays known ones and verifies them deterministically. That
is deliberate — a tool that only replays a frozen pack is safe to run and to read.

## License

MIT — see [LICENSE](https://github.com/m4vic/asrt-bench/blob/master/LICENSE).
