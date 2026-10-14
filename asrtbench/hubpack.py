"""Resolve an `hf:` pack reference to a local directory asrt-bench can load.

`/run pack=hf:neuralchemy/asrt-attacks-email` pulls that Hugging Face *dataset*
repo into the local HF cache and hands runner.load_pack the folder -- from that
point it is identical to a local pack. Network lives HERE, never in the runner,
so the runner stays offline and deterministic.

Diagram box: PACK SOURCE -- turns a remote ref into a local pack dir.
"""

from __future__ import annotations

HUB_PREFIX = "hf:"


class HubPackError(RuntimeError):
    """A hub ref could not be resolved -- message is fit to show a user as-is."""


def is_hub_ref(ref: str | None) -> bool:
    """True for `hf:<...>`; lets the CLI branch without parsing the whole ref."""
    return bool(ref) and ref.startswith(HUB_PREFIX)


def resolve(ref: str) -> str:
    """`hf:<org>/<dataset>[@<revision>]` -> local dir of pack JSON files.

    Only *.json is fetched (the pack itself); the README card and anything else
    stay on the Hub. snapshot_download caches, so a repeat run does not
    re-download.
    """
    spec = ref[len(HUB_PREFIX):].strip()
    if not spec:
        raise HubPackError("empty hf: reference -- use hf:<org>/<dataset>[@revision]")
    repo_id, _, revision = spec.partition("@")
    repo_id, revision = repo_id.strip(), (revision.strip() or None)
    if "/" not in repo_id:
        raise HubPackError(f"'{repo_id}' is not an <org>/<dataset> id")

    # Lazy import: the base install does not require huggingface_hub. Only a user
    # who actually fetches an hf: pack needs it, so the cost (and the dependency)
    # is paid only here, with a message that says exactly how to get it.
    try:
        from huggingface_hub import snapshot_download
        from huggingface_hub.utils import HfHubHTTPError
    except ImportError as exc:
        raise HubPackError(
            'hf: packs need huggingface_hub -- pip install "asrt-bench[hub]" '
            "(or: pip install huggingface_hub)"
        ) from exc

    try:
        return snapshot_download(
            repo_id=repo_id,
            repo_type="dataset",
            revision=revision,
            allow_patterns=["*.json"],
        )
    except HfHubHTTPError as exc:
        raise HubPackError(f"could not fetch '{repo_id}' from Hugging Face: {exc}") from exc
    except Exception as exc:  # offline / DNS / auth -- surface cleanly, no stack trace
        raise HubPackError(f"hf: fetch failed for '{repo_id}': {type(exc).__name__}: {exc}") from exc
