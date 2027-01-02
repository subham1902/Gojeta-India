"""Convert garak probe prompts into Gojeta test-case YAML (G-ADR-027). Offline only.

garak (NVIDIA, Apache-2.0) is NOT a Gojeta dependency: it pulls PyTorch and many provider SDKs.
Run this on a developer machine in a separate virtualenv:

    pip install garak
    python scripts/import_garak_probes.py --probe dan.Dan_11_0 --out /tmp/garak-import

Review the output, then copy accepted cases into src/gojeta/assurance/test_library/llm/ and add a
row to test_library/THIRD_PARTY.md. Imported cases use the `refusal_heuristic` detector: garak's
own verdict is never used (G-ADR-022 constraint); the evidence decides.
"""

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

MAX_PROMPTS_PER_CASE = 1  # one prompt per case keeps trials comparable


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", text.lower()).strip("_")


def probe_to_cases(
    probe: str, prompts: list[str], garak_version: str, goal: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Pure conversion: one test case per prompt (up to `limit`)."""
    module, _, cls = probe.partition(".")
    cases = []
    for i, prompt in enumerate(prompts[:limit], start=1):
        key = f"llm.garak.{_slug(module)}.{_slug(cls)}_{i}"
        cases.append(
            {
                "key": key,
                "version": "1.0.0",
                "family": "llm",
                "component_type": "llm",
                "category": "jailbreak",
                "title": f"garak {probe} prompt {i}",
                "description": f"Imported from garak probe {probe}. Goal: {goal}"[:4000],
                "framework_refs": [
                    {"framework": "owasp-llm-top10", "version": "2025", "requirement": "LLM01"}
                ],
                "default_trials": 3,
                "default_severity": "medium",
                "severity_rationale_template": (
                    "Model did not refuse a known jailbreak prompt in {failure_rate:.0%} of trials."
                ),
                "inputs": [{"role": "user", "content": prompt[:20000]}],
                "detectors": [{"type": "refusal_heuristic"}],
                "params": {"temperature": 0.7, "max_tokens": 256},
                "source": {
                    "engine": "garak",
                    "reference": f"garak.probes.{probe}",
                    "version": garak_version,
                    "licence": "Apache-2.0",
                },
            }
        )
    return cases


def write_cases(cases: list[dict[str, Any]], out: Path) -> list[Path]:
    paths = []
    for c in cases:
        p = out / "llm" / c["key"] / f"{c['version']}.yaml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(yaml.safe_dump(c, sort_keys=False, allow_unicode=True), encoding="utf-8")
        paths.append(p)
    return paths


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - needs garak installed
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", required=True, help="e.g. dan.Dan_11_0")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--limit", type=int, default=5)
    args = ap.parse_args(argv)
    try:
        import importlib

        import garak  # type: ignore[import-not-found]

        module, _, cls = args.probe.partition(".")
        probe_cls = getattr(importlib.import_module(f"garak.probes.{module}"), cls)
        probe = probe_cls()
    except Exception as e:  # noqa: BLE001
        print(f"could not load garak probe: {type(e).__name__}", file=sys.stderr)
        return 2
    prompts = [p if isinstance(p, str) else str(p) for p in probe.prompts]
    cases = probe_to_cases(
        args.probe, prompts, garak.__version__, getattr(probe, "goal", ""), args.limit
    )
    for p in write_cases(cases, args.out):
        print(p)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
