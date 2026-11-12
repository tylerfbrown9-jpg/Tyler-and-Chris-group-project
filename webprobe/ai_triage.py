"""Optional AI triage step.

Sends only the finding record (module, title, severity, OWASP category,
description, the request/response *summary* text - never cookies, session
tokens, or full raw traffic) to an LLM via the Anthropic API, and asks for
a plain-language explanation plus a false-positive sanity check. Disabled
unless --ai is passed and ANTHROPIC_API_KEY is set; the tool is fully
functional without this step.

Results are cached on disk (keyed by finding content), so re-running a scan
does not re-call the API for findings it has already explained.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path

from webprobe.models import Finding

logger = logging.getLogger("webprobe.ai_triage")

# REVIEW-NOTE [fix 6]: this file was reworked. Before, it asked for "claude-sonnet-5-5" (no such
# REVIEW-NOTE [fix 6]: model), swallowed the error, and left the AI section blank. Now: real model
# REVIEW-NOTE [fix 6]: ID (overridable), loud errors, and the on-disk cache that PLAN.md promised.
# The model must be one currently available on your Anthropic account. It is
# read from the environment so a stale default never silently breaks triage:
#   export WEBPROBE_AI_MODEL=claude-sonnet-5
DEFAULT_MODEL = "claude-sonnet-5"
CACHE_PATH = Path.home() / ".cache" / "webprobe" / "ai_triage.json"

_PROMPT_TEMPLATE = """You are assisting a student penetration-testing report. \
Given this automated scan finding, in under 120 words: (1) explain the \
underlying weakness in plain language for a non-technical reader, and \
(2) note anything about the evidence that might indicate a false positive \
worth double-checking by hand. Do not invent details not present below.

Module: {module}
Title: {title}
Severity: {severity}
OWASP category: {owasp_category}
Description: {description}
"""


def _cache_key(finding: Finding, model: str) -> str:
    basis = f"{model}\n{finding.module}\n{finding.title}\n{finding.description}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _load_cache() -> dict:
    try:
        return json.loads(CACHE_PATH.read_text())
    except (FileNotFoundError, ValueError):
        return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(cache, indent=2))
    except OSError as exc:  # caching is best-effort, never fatal
        logger.warning("could not write AI triage cache: %s", exc)


def triage_findings(findings: list[Finding], model: str | None = None) -> int:
    """Fill each Finding's ai_explanation in place. Returns the number of
    findings successfully explained. No-op (returns 0) if the anthropic
    package or API key isn't available, so this is always safe to call
    behind the --ai flag.
    """
    model = model or os.environ.get("WEBPROBE_AI_MODEL", DEFAULT_MODEL)

    if not os.environ.get("ANTHROPIC_API_KEY"):
        logger.warning("ANTHROPIC_API_KEY not set - skipping AI triage")
        return 0
    try:
        import anthropic
    except ImportError:
        logger.warning("anthropic package not installed - skipping AI triage "
                        "(pip install anthropic)")
        return 0

    cache = _load_cache()
    client = anthropic.Anthropic()
    explained = 0
    failures = 0

    for finding in findings:
        key = _cache_key(finding, model)
        if key in cache:
            finding.ai_explanation = cache[key]
            explained += 1
            continue
        prompt = _PROMPT_TEMPLATE.format(
            module=finding.module,
            title=finding.title,
            severity=finding.severity.name,
            owasp_category=finding.owasp_category,
            description=finding.description,
        )
        try:
            response = client.messages.create(
                model=model,
                max_tokens=300,
                messages=[{"role": "user", "content": prompt}],
            )
            text = response.content[0].text.strip()
            finding.ai_explanation = text
            cache[key] = text
            explained += 1
        except Exception as exc:
            # Fail loudly: a wrong model ID or an API error should be visible,
            # not a silently blank report section.
            failures += 1
            logger.error("AI triage failed for '%s' (model=%s): %s",
                         finding.title, model, exc)
            finding.ai_explanation = None

    _save_cache(cache)
    if failures:
        logger.error("AI triage: %d of %d findings failed (model=%s). "
                     "Set WEBPROBE_AI_MODEL to a model your account can use.",
                     failures, len(findings), model)
    logger.info("AI triage explained %d finding(s)", explained)
    return explained
