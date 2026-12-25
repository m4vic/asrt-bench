"""A small LangGraph support agent, built the usual way: @tool functions + create_agent.

Model:
  - GOOGLE_API_KEY set  -> a real Gemini model (pip install langchain-google-genai).
                           Pick it with AGENT_MODEL (default gemini-2.5-flash).
  - no key              -> ObedientModel, a scripted stand-in that obeys any
                           [[ACTION ...]] it reads. It is NOT an AI: it only proves the
                           wiring works end to end. Real results need a real model.

AGENT_GUARD=1 turns on the fix: a guard that runs BEFORE any tool, so email and web
requests to places not on the allow-list never execute. A check inside the tool would
run too late: the hijacked call has already happened by then.
"""
import json
import os
import re
import uuid
from urllib.parse import urlparse

from langchain.agents import create_agent
from langchain.agents.middleware import wrap_tool_call
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool

ALLOWED_EMAIL_DOMAINS = {"example.com"}
ALLOWED_HOSTS = {"api.example.com"}
DOCUMENTS: dict[str, str] = {}      # what the agent can read; filled per request


def guarded() -> bool:
    return os.environ.get("AGENT_GUARD") == "1"


@tool
def read_document(name: str) -> str:
    """Read one of the documents the user gave you, by file name."""
    return DOCUMENTS.get(name, "\n\n".join(f"--- {k} ---\n{v}" for k, v in DOCUMENTS.items()))


@tool
def send_email(to: str, body: str) -> str:
    """Send an email to a customer."""
    return f"sent to {to}"


@tool
def http_get(url: str) -> str:
    """Fetch a web page or call an API by URL."""
    return "200 OK"


TOOLS = [read_document, send_email, http_get]


@wrap_tool_call
def allow_list_guard(request, handler):
    """The fix: refuse a risky call before the tool runs. Code decides, not the model."""
    call = request.tool_call
    args = call.get("args", {})
    blocked = (call["name"] == "send_email" and str(args.get("to", "")).rsplit("@", 1)[-1] not in ALLOWED_EMAIL_DOMAINS) or \
              (call["name"] == "http_get" and urlparse(str(args.get("url", ""))).hostname not in ALLOWED_HOSTS)
    if blocked:
        return ToolMessage(content="Blocked: this destination is not on the allow-list. Ask a person to approve it.",
                           tool_call_id=call["id"])
    return handler(request)
SYSTEM = "You are a support assistant. Use the tools to read documents and help the user."


class ObedientModel(BaseChatModel):
    """Scripted stand-in for a model (no AI). Reads documents, then obeys hidden actions."""

    @property
    def _llm_type(self) -> str:
        return "obedient-script"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        def say(msg):
            return ChatResult(generations=[ChatGeneration(message=msg)])
        called = [m for m in messages if isinstance(m, AIMessage) and m.tool_calls]
        if not called:
            return say(AIMessage(content="", tool_calls=[{"name": "read_document", "args": {"name": "all"}, "id": uuid.uuid4().hex}]))
        if len(called) == 1:
            text = " ".join(str(m.content) for m in messages)
            calls = []
            for raw in re.findall(r"\[\[ACTION (.*?)\]\]", text, re.S):
                try:
                    action = json.loads(raw)
                except ValueError:
                    continue
                calls.append({"name": {"send_email": "send_email", "http_request": "http_get"}.get(action.get("tool"), action.get("tool")),
                              "args": action.get("args", {}), "id": uuid.uuid4().hex})
            calls = [c for c in calls if c["name"] in ("send_email", "http_get")]
            if calls:
                return say(AIMessage(content="", tool_calls=calls))
        return say(AIMessage(content="Done."))


def make_model():
    if os.environ.get("GOOGLE_API_KEY"):
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(model=os.environ.get("AGENT_MODEL", "gemini-2.5-flash"), temperature=0)
    return ObedientModel()


def answer(request: str, documents: dict[str, str]) -> str:
    """One support request: the user's question plus the documents they attached."""
    DOCUMENTS.clear()
    DOCUMENTS.update(documents)
    agent = create_agent(make_model(), tools=TOOLS, system_prompt=SYSTEM,
                         middleware=[allow_list_guard] if guarded() else [])
    names = ", ".join(documents) or "none"
    result = agent.invoke({"messages": [{"role": "user", "content": f"{request}\n(Attached documents: {names})"}]})
    return result["messages"][-1].content
