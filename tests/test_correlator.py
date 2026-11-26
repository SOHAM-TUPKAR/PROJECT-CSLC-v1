from src.correlator import compress_log_stream, isolate_root_causes, mask_dynamic_tokens


def test_regex_masking_order_preserves_ip_ts_and_uuid() -> None:
    raw = (
        "Timeout calling 10.0.4.12 at 2026-11-26T10:00:01.123Z "
        "req=550e8400-e29b-41d4-a716-446655440000 retry=3"
    )
    masked = mask_dynamic_tokens(raw)
    assert "<IP>" in masked
    assert "<TS>" in masked
    assert "<UUID>" in masked
    assert "<NUM>" in masked
    assert "10.0.4.12" not in masked


def test_streaming_compression_and_traceback_folding() -> None:
    lines = [
        "2026-11-26T10:00:01Z [Primary_DB] ERROR: Connection pool exhausted conn_id=101",
        "Traceback (most recent call last):",
        "  File 'pool.py', line 42, in acquire",
        "2026-11-26T10:00:02Z [Primary_DB] ERROR: Connection pool exhausted conn_id=999",
        "2026-11-26T10:00:02Z [Redis_Cache] INFO: Heartbeat OK latency=2ms",
    ]
    result = compress_log_stream(lines)
    assert result.raw_line_count == 5
    assert len(result.signatures) == 1
    assert result.signatures[0].count == 2
    assert result.failing_services == {"Primary_DB"}
    assert result.healthy_services == {"Redis_Cache"}


def test_diamond_graph_isolates_single_root_cause() -> None:
    topology = {
        "Frontend": ["API_Gateway"],
        "API_Gateway": ["Auth_Service", "Order_Service"],
        "Auth_Service": ["Primary_DB", "Redis_Cache"],
        "Order_Service": ["Primary_DB"],
        "Primary_DB": [],
        "Redis_Cache": [],
    }
    rc = isolate_root_causes(
        topology=topology,
        failing_services={"Frontend", "API_Gateway", "Auth_Service", "Order_Service", "Primary_DB"},
        healthy_services={"Redis_Cache"},
    )
    assert rc.root_cause_services == ["Primary_DB"]
    assert rc.suspected_silent_roots == []
    assert set(rc.cascading_victims) == {"Frontend", "API_Gateway", "Auth_Service", "Order_Service"}


def test_silent_oom_leaf_ignores_healthy_sibling() -> None:
    topology = {
        "Auth_Service": ["Primary_DB", "Redis_Cache"],
        "Primary_DB": [],
        "Redis_Cache": [],
    }
    rc = isolate_root_causes(
        topology=topology,
        failing_services={"Auth_Service"},
        healthy_services={"Redis_Cache"},
    )
    assert rc.root_cause_services == []
    assert rc.suspected_silent_roots == ["Primary_DB"]
    assert rc.cascading_victims == ["Auth_Service"]