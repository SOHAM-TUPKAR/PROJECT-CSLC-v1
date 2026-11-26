from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List
import streamlit as st
from src.ai import generate_postmortem
from src.correlator import compress_log_stream, isolate_root_causes
from src.schemas import CompressionResult, RemediationResponse, RootCauseResult

DATA_DIR: Path = Path(__file__).parent / "data"
DEFAULT_TOPOLOGY_PATH: Path = DATA_DIR / "topology.json"
DEFAULT_LOG_PATH: Path = DATA_DIR / "sample_outage.log"

st.set_page_config(page_title="CSLC — Root-Cause Correlator", layout="wide")
st.title("CSLC — Cascading Server-Log Correlator")
st.caption("Deterministic O(N·L) log compression + O(V+E) causal graph isolation + scoped AI remediation")


def build_graphviz_dot(
    topology: Dict[str, List[str]],
    root_cause: RootCauseResult,
    healthy_services: set[str],
) -> str:
    """
    Converts topology and fault classifications into Graphviz DOT syntax.
    Time Complexity: O(V + E) | Space Complexity: O(V + E).
    """
    lines: List[str] = ['digraph CSLC {', '  rankdir="LR";', '  node [shape=box, style=filled];']

    all_nodes: set[str] = set(topology.keys())
    for deps in topology.values():
        all_nodes.update(deps)

    for node in sorted(all_nodes):
        if node in root_cause.root_cause_services:
            style = 'fillcolor="#d32f2f", fontcolor="white", label="' + node + '\\n(ROOT CAUSE)"'
        elif node in root_cause.suspected_silent_roots:
            style = 'fillcolor="#6a1b9a", fontcolor="white", label="' + node + '\\n(SILENT ROOT)"'
        elif node in root_cause.cascading_victims:
            style = 'fillcolor="#f57c00", fontcolor="white", label="' + node + '\\n(VICTIM)"'
        elif node in healthy_services:
            style = 'fillcolor="#2e7d32", fontcolor="white", label="' + node + '\\n(HEALTHY)"'
        else:
            style = 'fillcolor="#eceff1", fontcolor="black"'
        lines.append(f'  "{node}" [{style}];')

    for caller, deps in topology.items():
        for dep in deps:
            lines.append(f'  "{caller}" -> "{dep}";')

    lines.append("}")
    return "\n".join(lines)


def run_analysis(log_lines: Iterable[str], topology: Dict[str, List[str]]) -> None:
    compression: CompressionResult = compress_log_stream(log_lines)
    root_cause: RootCauseResult = isolate_root_causes(
        topology=topology,
        failing_services=compression.failing_services,
        healthy_services=compression.healthy_services,
    )
    remediation: RemediationResponse = generate_postmortem(
        root_cause=root_cause,
        top_signatures=compression.signatures,
    )

    raw_count: int = compression.raw_line_count
    unique_count: int = len(compression.signatures)
    reduction_pct: float = (
        round((1.0 - (unique_count / raw_count)) * 100.0, 2) if raw_count > 0 else 0.0
    )

    st.session_state["cslc_result"] = {
        "topology": topology,
        "compression": compression,
        "root_cause": root_cause,
        "remediation": remediation,
        "reduction_pct": reduction_pct,
    }


default_topology_str: str = (
    DEFAULT_TOPOLOGY_PATH.read_text(encoding="utf-8")
    if DEFAULT_TOPOLOGY_PATH.exists()
    else '{"API_Gateway": ["Primary_DB"], "Primary_DB": []}'
)

left_col, right_col = st.columns(2)
with left_col:
    uploaded_log = st.file_uploader("1. Upload Server Log (.log or .txt)", type=["log", "txt"])
with right_col:
    topology_text: str = st.text_area("2. Service Dependency Map (topology.json)", value=default_topology_str, height=180)

btn_col1, btn_col2 = st.columns(2)
analyze_uploaded = btn_col1.button("Analyze Uploaded Log", type="primary", use_container_width=True)
run_demo = btn_col2.button("Run Built-In Sample Outage", use_container_width=True)

if analyze_uploaded or run_demo:
    try:
        parsed_topology: Dict[str, List[str]] = json.loads(topology_text)
        if not isinstance(parsed_topology, dict):
            raise ValueError("Topology JSON must be a dictionary mapping service -> list of dependencies.")
    except ValueError as exc:
        st.error(f"Invalid Topology JSON: {exc}")
    else:
        if run_demo:
            if not DEFAULT_LOG_PATH.exists():
                st.error("Missing data/sample_outage.log.")
            else:
                with DEFAULT_LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
                    run_analysis(f, parsed_topology)
        elif uploaded_log is None:
            st.warning("Upload a .log file first, or click 'Run Built-In Sample Outage'.")
        else:
            uploaded_log.seek(0)
            line_stream = (raw.decode("utf-8", errors="replace") for raw in uploaded_log)
            run_analysis(line_stream, parsed_topology)

if "cslc_result" in st.session_state:
    res = st.session_state["cslc_result"]
    comp: CompressionResult = res["compression"]
    rc: RootCauseResult = res["root_cause"]
    rem: RemediationResponse = res["remediation"]

    st.divider()
    m1, m2, m3 = st.columns(3)
    m1.metric("Raw Log Lines", comp.raw_line_count)
    m2.metric("Unique Error Templates", len(comp.signatures))
    m3.metric("Noise Removed", f"{res['reduction_pct']}%")

    if rc.root_cause_services:
        st.error(f"Confirmed Root Cause: {', '.join(rc.root_cause_services)}")
    if rc.suspected_silent_roots:
        st.warning(f"Suspected Silent Leaf Crash (Zero Logs): {', '.join(rc.suspected_silent_roots)}")
    if rc.cascading_victims:
        st.info(f"Cascading Upstream Victims: {', '.join(rc.cascading_victims)}")

    st.subheader("Service Dependency & Fault Graph")
    dot_graph: str = build_graphviz_dot(res["topology"], rc, comp.healthy_services)
    st.graphviz_chart(dot_graph, use_container_width=True)

    st.subheader(f"Remediation Plan (Severity: {rem.severity})")
    if rem.used_fallback:
        st.caption("Mode: Deterministic Local Fallback (add ADAPTION_API_KEY in .env for live Adaption model output)")
    st.write(rem.root_cause_summary)
    for idx, step in enumerate(rem.mitigation_steps, start=1):
        st.write(f"{idx}. {step}")

    if st.checkbox("Show Compressed Error Templates"):
        st.dataframe(
            [sig.model_dump() for sig in comp.signatures],
            use_container_width=True,
        )