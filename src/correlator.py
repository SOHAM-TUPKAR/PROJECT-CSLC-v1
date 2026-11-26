from __future__ import annotations

import re
from typing import Dict, Iterable, List, Set, Tuple
from src.schemas import CompressionResult, ErrorSignature, RootCauseResult

# Pre-compile regex patterns once at import time to avoid per-line compilation overhead.
# Order is strict: mask composite tokens (Timestamp, UUID, IP, Hex) BEFORE generic numbers.
LOG_HEADER_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"\[(?P<service>[A-Za-z0-9_\-]+)\]\s+"
    r"(?P<level>INFO|WARN|WARNING|ERROR|FATAL|CRITICAL):\s*(?P<msg>.*)$"
)
TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Require at least one digit inside 8+ char hex tokens so plain English words are not masked.
HEX_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,})\b")
NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")

ERROR_LEVELS: Set[str] = {"ERROR", "FATAL", "CRITICAL"}
HEALTHY_LEVELS: Set[str] = {"INFO", "WARN", "WARNING"}


def mask_dynamic_tokens(message: str) -> str:
    """
    Replaces variable values (timestamps, UUIDs, IPs, hex IDs, numbers) with fixed tags.
    Time Complexity: O(L) | Space Complexity: O(L), where L is character length of message.
    """
    cleaned: str = message.strip()
    cleaned = TS_RE.sub("<TS>", cleaned)
    cleaned = UUID_RE.sub("<UUID>", cleaned)
    cleaned = IP_RE.sub("<IP>", cleaned)
    cleaned = HEX_RE.sub("<HEX>", cleaned)
    cleaned = NUM_RE.sub("<NUM>", cleaned)
    return cleaned


def compress_log_stream(lines: Iterable[str]) -> CompressionResult:
    """
    Streams log lines one-by-one without loading the full file into RAM.
    Time Complexity: O(N * L + U log U) for N lines of avg length L and U unique templates.
    Space Complexity: O(U * L) heap memory (since U << N in cascading outages).
    """
    raw_line_count: int = 0
    counts: Dict[Tuple[str, str], int] = {}
    first_seen: Dict[Tuple[str, str], str] = {}
    failing_services: Set[str] = set()
    healthy_services: Set[str] = set()

    for raw_line in lines:
        raw_line_count += 1
        match = LOG_HEADER_RE.match(raw_line.strip())

        # Fold/ignore blank lines and indented multi-line stack-trace continuations.
        if match is None:
            continue

        ts: str = match.group("ts")
        service: str = match.group("service")
        level: str = match.group("level")
        msg: str = match.group("msg")

        if level in HEALTHY_LEVELS:
            healthy_services.add(service)
            continue

        if level in ERROR_LEVELS:
            failing_services.add(service)
            template: str = mask_dynamic_tokens(msg)
            key: Tuple[str, str] = (service, template)

            # O(1) average hash-table update
            if key in counts:
                counts[key] += 1
                if ts < first_seen[key]:
                    first_seen[key] = ts
            else:
                counts[key] = 1
                first_seen[key] = ts

    signatures: List[ErrorSignature] = [
        ErrorSignature(
            service=svc,
            template=tmpl,
            count=cnt,
            first_seen=first_seen[(svc, tmpl)],
        )
        for (svc, tmpl), cnt in counts.items()
    ]
    signatures.sort(key=lambda sig: (-sig.count, sig.first_seen, sig.service))

    return CompressionResult(
        raw_line_count=raw_line_count,
        signatures=signatures,
        failing_services=failing_services,
        healthy_services=healthy_services,
    )


def isolate_root_causes(
    topology: Dict[str, List[str]],
    failing_services: Set[str],
    healthy_services: Set[str],
) -> RootCauseResult:
    """
    Classifies failing services using directed dependency graph G = (V, E).
    Edge u -> v means service u depends on service v.
    Time Complexity: O(V + E) graph pass (+ O(V log V) deterministic output sorting).
    Space Complexity: O(V + E).
    """
    root_causes: Set[str] = set()
    silent_roots: Set[str] = set()
    victims: Set[str] = set()

    for service in failing_services:
        dependencies: List[str] = topology.get(service, [])
        has_failing_dep: bool = False
        has_silent_dep: bool = False

        for dep in dependencies:
            if dep in failing_services:
                has_failing_dep = True
            elif dep not in healthy_services:
                # Caller failed while dependency emitted zero ERROR and zero INFO logs (e.g., OOM kill).
                has_silent_dep = True
                silent_roots.add(dep)

        if has_failing_dep or has_silent_dep:
            victims.add(service)
        else:
            root_causes.add(service)

    return RootCauseResult(
        root_cause_services=sorted(root_causes),
        suspected_silent_roots=sorted(silent_roots),
        cascading_victims=sorted(victims),
    )