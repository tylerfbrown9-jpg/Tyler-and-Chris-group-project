"""Optional AI triage step.

Sends only the finding record (module, title, severity, OWASP category,
description, the request/response *summary* text - never cookies, session
tokens, or full raw traffic) to an LLM via the Anthropic API, and asks for
a plain-language explanation plus a draft remediation note. Disabled
unless --ai is passed and ANTHROPIC_API_KEY is set; the tool is fully
functional without this step.
"""

from __future__ import annotations

import logging
import os

from webprobe.models import Finding

logger = logging.getLogger("webprobe.ai_triage")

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


def triage_findings(findings: list[Finding], model: str = "claude-sonnet-5-5") -> None:
    """Mutates each Finding's ai_explanation in place. No-op if the
    anthropic package or API key isn't available, so this is always safe
    to call behind the --ai flag."""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        logger.warning("ANTHROPIC_API_KEY not set - skipping AI triage")
        return

    try:
        import anthropic
    except ImportError:
        logger.warning("anthropic package not installed - skipping AI triage "
                        "(pip install anthropic)")
        return

    client = anthropic.Anthropic()
    for finding in findings:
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
            finding.ai_explanation = response.content[0].text.strip()
        except Exception as exc:  # pragma: no cover - network/API errors
            logger.warning("AI triage failed for '%s': %s", finding.title, exc)
            finding.ai_explanation = None
