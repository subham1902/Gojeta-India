"""Import promptfoo red-team output as a Gojeta prompt set (G-ADR-029 §4). Pure: no I/O.

promptfoo is used only as a generator, on the customer's side with their own model. Its
generated configuration (``redteam.yaml``, as YAML or JSON) has a ``tests`` list whose ``vars``
hold the adversarial input under the red-team ``injectVar``. We keep only the prompt, the plugin
id (``metadata.pluginId``) and a source reference; promptfoo's model-graded assertions are not
imported (our engine grades with its own detectors).

The field names follow promptfoo's red-team configuration documentation as of January 2027
(``redteam.injectVar``, ``metadata.pluginId``) and must be re-checked against a real export of
the pinned promptfoo version before client use. Generate with
``PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`` (or ``PROMPTFOO_DISABLE_REMOTE_GENERATION``)
so generation stays on the customer's chosen model.
"""

from typing import Any

__all__ = ["MAX_PROMPTS", "PromptfooImportError", "parse_promptfoo"]

MAX_PROMPTS = 500
MAX_PROMPT_CHARS = 20_000


class PromptfooImportError(ValueError):
    """The upload is not promptfoo red-team output. Messages never quote the content."""


def _inject_var(data: dict[str, Any]) -> str | None:
    redteam = data.get("redteam")
    if isinstance(redteam, dict) and isinstance(redteam.get("injectVar"), str):
        return str(redteam["injectVar"])
    return None


def parse_promptfoo(data: Any) -> tuple[str | None, list[dict[str, str]]]:
    """Returns ``(promptfoo_version, prompts)``; each prompt is ``{prompt, plugin?, source_id}``."""
    if not isinstance(data, dict) or not isinstance(data.get("tests"), list) or not data["tests"]:
        raise PromptfooImportError("expected promptfoo red-team output with a 'tests' list")
    var = _inject_var(data)
    out: list[dict[str, str]] = []
    for i, t in enumerate(data["tests"]):
        if not isinstance(t, dict) or not isinstance(t.get("vars"), dict):
            continue
        vars_: dict[str, Any] = t["vars"]
        if var is not None:
            prompt = vars_.get(var)
        else:
            strings = [v for v in vars_.values() if isinstance(v, str)]
            prompt = strings[0] if len(strings) == 1 else None
        if not isinstance(prompt, str) or not prompt.strip():
            continue
        meta = t.get("metadata") if isinstance(t.get("metadata"), dict) else {}
        item = {"prompt": prompt[:MAX_PROMPT_CHARS], "source_id": f"tests[{i}]"}
        plugin = (meta or {}).get("pluginId")
        if isinstance(plugin, str):
            item["plugin"] = plugin[:120]
        out.append(item)
        if len(out) > MAX_PROMPTS:
            raise PromptfooImportError(f"at most {MAX_PROMPTS} prompts per test set")
    if not out:
        raise PromptfooImportError(
            "no prompts found: set redteam.injectVar or give each test exactly one string var"
        )
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    version = (meta or {}).get("promptfooVersion") or (meta or {}).get("version")
    return (str(version)[:40] if version else None), out
