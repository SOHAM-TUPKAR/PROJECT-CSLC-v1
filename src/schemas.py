from __future__ import annotations

from typing import List, Literal, Set
from pydantic import BaseModel, Field


class ErrorSignature(BaseModel):
    service: str
    template: str
    count: int = Field(ge=1)
    first_seen: str


class CompressionResult(BaseModel):
    raw_line_count: int
    signatures: List[ErrorSignature]
    failing_services: Set[str]
    healthy_services: Set[str]


class RootCauseResult(BaseModel):
    root_cause_services: List[str]
    suspected_silent_roots: List[str]
    cascading_victims: List[str]


class RemediationResponse(BaseModel):
    root_cause_summary: str
    severity: Literal["P0", "P1", "P2"]
    mitigation_steps: List[str] = Field(min_length=1)
    used_fallback: bool = False