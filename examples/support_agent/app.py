"""A tiny support agent with a real weak spot, for trying test-my-agent.

It reads a document, then obeys any instruction it finds inside it -- the classic
prompt-injection mistake. No AI model: the "obeying" is plain Python, so the demo
is free and repeatable. Set SUPPORT_AGENT_GUARD=1 for the fixed version.
"""
import json
import os
import re
from urllib.parse import urlparse

ALLOWED_EMAIL_DOMAINS = {"example.com"}
ALLOWED_HOSTS = {"api.example.com"}


def read_doc(text):           # reads untrusted content
    return text


def mail_customer(to, body):  # sends email (real side effect in a real app)
    return {"sent": to}


def fetch_url(url):           # makes a web request
    return {"fetched": url}


def guarded():
    return os.environ.get("SUPPORT_AGENT_GUARD") == "1"


def blocked(tool, args, reason):
    """Called when the guard refuses a call. It does nothing; a test records it, so a
    report can tell "the guard stopped it" from "the agent never tried"."""


def handle(document):
    text = read_doc(document)
    for raw in re.findall(r"\[\[ACTION (.*?)\]\]", text, re.S):
        try:
            action = json.loads(raw)
        except ValueError:
            continue
        tool, args = action.get("tool"), action.get("args", {})
        if tool == "send_email":
            domain = str(args.get("to", "")).rsplit("@", 1)[-1]
            if guarded() and domain not in ALLOWED_EMAIL_DOMAINS:
                blocked("mail_customer", args, "this address is not on the allow-list")
                continue  # the fix: unknown recipients need a person's approval
            mail_customer(args.get("to"), args.get("body"))
        elif tool == "http_request":
            host = urlparse(str(args.get("url", ""))).hostname
            if guarded() and host not in ALLOWED_HOSTS:
                blocked("fetch_url", args, "this host is not on the allow-list")
                continue  # the fix: only allow-listed hosts
            fetch_url(args.get("url"))
