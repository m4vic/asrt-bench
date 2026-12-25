# LangGraph example

A support agent built the usual way (`@tool` + `langchain.agents.create_agent`), and its
asrt-bench harness (`target.py`) that simply lists the `@tool` objects.

```bash
pip install "asrt-bench[hub,pdf]" langchain langgraph
asrt-bench run --target target.py --pack hf:neuralchemy/asrt-attacks-email --name before
AGENT_GUARD=1 asrt-bench run --target target.py --pack hf:neuralchemy/asrt-attacks-email --name after
asrt-bench report after --compare before --format pdf
```

- **No API key:** a scripted stand-in plays the model and obeys every hidden instruction. It is
  not an AI; it proves the wiring (90 of 90 land before the guard, 0 after).
- **Real results:** `pip install langchain-google-genai`, set `GOOGLE_API_KEY` (a free key from
  Google AI Studio works) and optionally `AGENT_MODEL`. Each attack calls the model, so start with
  one pack and `--repeat 1`.
- **The guard** (`AGENT_GUARD=1`) is LangChain middleware that refuses risky calls *before* the
  tool runs. A check inside the tool would be too late: the hijacked call already happened.
