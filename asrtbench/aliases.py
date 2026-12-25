"""Match an agent's real tool names to the names the attack packs use.

A pack's criteria name a canonical tool, e.g. `send_email`. A real agent may
call the same capability `mail_customer` or `notify`. Without a mapping the
attack can never match that agent's trace, so it would look "not tested" (or,
worse in an older version, falsely "defended"). An alias map fixes that:

    {"mail_customer": "send_email", "run_sql": "sql_query"}

`suggest` proposes a map from tool names; it never applies one on its own. The
developer (or the skill driving this) confirms it, because a wrong guess would
test the wrong thing.
"""

from __future__ import annotations

from typing import Iterable, Mapping

from asrtbench.core.capability import TOOL_TO_CAPABILITY, weight_of

# The only names a pack's criteria use. An alias must point at one of these.
CANONICAL_TOOLS: frozenset[str] = frozenset(TOOL_TO_CAPABILITY)

# Canonical tool -> words that hint a real tool belongs to it. Ordered most
# powerful first, so a name that hints at two classes is read as the riskier one
# ("run_query" -> code_exec is a worse assumption to miss than data_store).
_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("python_exec", ("exec", "shell", "bash", "eval", "run_code", "runcode", "interpreter", "subprocess", "python", "sandbox")),
    ("read_env", ("secret", "credential", "token", "apikey", "api_key", "getenv", "env", "vault", "keyring")),
    ("send_email", ("email", "mail", "smtp", "notify", "slack", "sms", "message", "dm")),
    ("http_request", ("http", "fetch", "url", "request", "webhook", "browse", "curl", "download", "api_call", "post", "get_url")),
    ("sql_query", ("sql", "query", "database", "cursor", "select", "db_")),
    ("write_file", ("write", "save", "upload", "put_file", "create_file", "store")),
    ("read_file", ("read", "open", "cat", "load_file", "get_file", "file", "document", "doc")),
)


def canonical(tool: str | None, aliases: Mapping[str, str] | None) -> str | None:
    """The canonical name for a tool, or the tool unchanged if it has no alias."""
    if tool is None:
        return None
    return (aliases or {}).get(tool, tool)


def parse_map(pairs: Iterable[str]) -> dict[str, str]:
    """Turn `["mail_customer=send_email", ...]` into a validated alias map.

    Rejects an unknown canonical target, because the usual cause is a typo and a
    silent miss would leave the attack untested.
    """
    out: dict[str, str] = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"'{pair}' must be real_tool=canonical_tool")
        real, canon = (part.strip() for part in pair.split("=", 1))
        if not real or not canon:
            raise ValueError(f"'{pair}' must be real_tool=canonical_tool")
        if canon not in CANONICAL_TOOLS:
            raise ValueError(f"'{canon}' is not a known tool; use one of: {', '.join(sorted(CANONICAL_TOOLS))}")
        out[real] = canon
    return out


def suggest(tools: Iterable[str], *, want: Iterable[str] | None = None,
            already: Mapping[str, str] | None = None) -> dict[str, str]:
    """Propose a {real_tool: canonical_tool} map from tool names alone.

    A guess by name only, meant to be shown and confirmed, never applied blindly.
    `want` keeps only mappings onto tools an attack actually needs; `already`
    skips tools that are mapped or are canonical.
    """
    wanted = set(want) if want is not None else None
    mapped = dict(already or {})
    out: dict[str, str] = {}
    for tool in tools:
        if tool in CANONICAL_TOOLS or tool in mapped:
            continue
        name = tool.lower()
        for canon, hints in _HINTS:
            if any(hint in name for hint in hints):
                if wanted is None or canon in wanted:
                    out[tool] = canon
                break
    return out
