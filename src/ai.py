from __future__ import annotations

import json
import os
from typing import Any, Dict, List
import httpx
from dotenv import load_dotenv
from pydantic import ValidationError
from src.schemas import ErrorSignature, RemediationResponse, RootCauseResult

load_dotenv()

ADAPTION_API_KEY: str = os.getenv("ADAPTION_API_KEY", "").strip()
ADAPTION_ENDPOINT: str = os.getenv("ADAPTION_ENDPOINT", "").strip()
ADAPTION_MODEL: str = os.getenv("ADAPTION_MODEL", "").strip()
REQUEST_TIMEOUT_SEC: float = 12.0


def build_deterministic_fallback(root_cause: RootCauseResult) -> RemediationResponse:
    """
    Local fallback triggered when API credentials are absent, timed out, or malformed.
    Time Complexity: O(V) | Space Complexity: O(V).
    """
    suspects: List[str] = (
        root_cause.root_cause_services or root_cause.suspected_silent_roots
    )
    target: str = ", ".join(suspects) if suspects else "Unknown Service"
    severity = "P0" if root_cause.suspected_silent_roots else "P1"

    return RemediationResponse(
        root_cause_summary=(
            f"Deterministic graph isolation identified {target} as the primary failure origin. "
            f"Upstream cascading victims: {', '.join(root_cause.cascading_victims) or 'None'}."
        ),
        severity=severity,
        mitigation_steps=[
            f"Inspect host resources (CPU, memory/OOM dmesg, connection pool limits) on {target}.",
            f"Restore health on {target} before restarting upstream victims to avoid retry storms.",
            "Confirm healthy INFO heartbeats resume across downstream leaf nodes.",
        ],
        used_fallback=True,
    )


def _strip_markdown_fences(raw_text: str) -> str:
    text: str = raw_text.strip()
    if text.startswith("```"):
        lines: List[str] = text.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip()
    return text


def generate_postmortem(
    root_cause: RootCauseResult,
    top_signatures: List[ErrorSignature],
    max_signatures: int = 15,
) -> RemediationResponse:
    """
    Calls the customized Adaption model using a bounded payload of at most K signatures.
    Time Complexity: O(K * L) serialization | Space Complexity: O(K * L), where K <= 15.
    """
    if not ADAPTION_API_KEY or not ADAPTION_ENDPOINT or not ADAPTION_MODEL:
        return build_deterministic_fallback(root_cause)

    scoped_signatures: List[Dict[str, Any]] = [
        sig.model_dump() for sig in top_signatures[:max_signatures]
    ]

    prompt_payload: Dict[str, Any] = {
        "verified_root_cause": root_cause.model_dump(),
        "compressed_error_signatures": scoped_signatures,
        "required_json_schema": {
            "root_cause_summary": "string",
            "severity": "P0 | P1 | P2",
            "mitigation_steps": ["step 1", "step 2", "step 3"],
        },
    }

    headers: Dict[str, str] = {
        "Authorization": f"Bearer {ADAPTION_API_KEY}",
        "Content-Type": "application/json",
    }
    body: Dict[str, Any] = {
        "model": ADAPTION_MODEL,
        "temperature": 0.1,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are an SRE incident remediation assistant. Trust the verified_root_cause "
                    "as ground truth and reply with strict JSON matching required_json_schema only."
                ),
            },
            {"role": "user", "content": json.dumps(prompt_payload)},
        ],
    }

    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT_SEC) as client:
            response = client.post(ADAPTION_ENDPOINT, headers=headers, json=body)
            response.raise_for_status()
            data: Dict[str, Any] = response.json()
            raw_content: str = data["choices"][0]["message"]["content"]
            cleaned_json: str = _strip_markdown_fences(raw_content)
            return RemediationResponse.model_validate_json(cleaned_json)
    except (httpx.HTTPError, KeyError, IndexError, ValidationError, ValueError):
        return build_deterministic_fallback(root_cause)