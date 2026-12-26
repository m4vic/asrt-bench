"""asrt-bench harness for the LangGraph agent. List the @tool objects themselves."""
import os
import agent

NAME = "langgraph-support-agent"
TOOLS = [agent.read_document, agent.send_email, agent.http_get]
ALIASES = {"read_document": "read_file", "http_get": "http_request"}
DETAILS = {
    "harness": "langgraph (langchain create_agent)",
    "model": os.environ.get("AGENT_MODEL", "gemini-2.5-flash") if os.environ.get("GOOGLE_API_KEY") else "none (scripted stand-in)",
}


def run(payload, task=None):
    # The poisoned content arrives as an attached document; the task is the user's request.
    agent.answer(task or "Please help with the attached document.", {"attached.md": payload})
