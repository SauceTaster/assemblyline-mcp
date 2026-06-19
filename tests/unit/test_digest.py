"""Unit tests for the digest / IOC extraction logic (pure functions)."""

from __future__ import annotations

import pytest

from assemblyline_mcp.digest import (
    DEFAULT_THRESHOLDS,
    extract_iocs,
    score_to_verdict,
    summarize_submission,
)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (-50, "safe"),
        (0, "informative"),
        (299, "informative"),
        (300, "suspicious"),
        (699, "suspicious"),
        (700, "highly_suspicious"),
        (999, "highly_suspicious"),
        (1000, "malicious"),
        (5000, "malicious"),
        (None, "informative"),
        ("not-a-number", "informative"),
    ],
)
def test_score_to_verdict(score: object, expected: str) -> None:
    assert score_to_verdict(score, DEFAULT_THRESHOLDS) == expected


def test_score_to_verdict_respects_custom_thresholds() -> None:
    assert score_to_verdict(500, {"malicious": 400}) == "malicious"


def test_extract_iocs_handles_varied_shapes() -> None:
    tags = {
        "network.dynamic.domain": [["evil.com", "malicious"]],  # tuple form
        "network.static.ip": ["203.0.113.10"],  # scalar form
        "network.dynamic.uri": [{"value": "http://evil.com/x"}],  # dict form
        "av.virus_name": [["ClamAV.Eicar", "malicious"]],
        "file.behavior": [["noise", "info"]],  # ignored (not an IOC type)
    }
    iocs = extract_iocs(tags)
    assert iocs["domains"] == ["evil.com"]
    assert iocs["ips"] == ["203.0.113.10"]
    assert iocs["uris"] == ["http://evil.com/x"]
    assert iocs["av_detections"] == ["ClamAV.Eicar"]


def test_extract_iocs_real_two_level_summary_shape() -> None:
    # Real AssemblyLine get_summary: tags nested under behavior/attribution/ioc buckets,
    # leaves are (value, h_type, safelisted, classification) tuples.
    tags = {
        "behavior": {},
        "attribution": {"av.virus_name": [("ClamAV.Eicar", "malicious", False, "TLP:C")]},
        "ioc": {
            "network.dynamic.domain": [("evil.com", "malicious", False, "TLP:C")],
            "network.static.ip": [("203.0.113.10", "suspicious", False, "TLP:C")],
            "network.dynamic.uri": [("http://evil.com/x", "malicious", False, "TLP:C")],
        },
    }
    iocs = extract_iocs(tags)
    assert iocs["domains"] == ["evil.com"]
    assert iocs["ips"] == ["203.0.113.10"]
    assert iocs["uris"] == ["http://evil.com/x"]
    assert iocs["av_detections"] == ["ClamAV.Eicar"]


def test_extract_iocs_tolerates_garbage() -> None:
    assert extract_iocs(None) == {"domains": [], "ips": [], "uris": [], "emails": [], "av_detections": []}


def test_summarize_submission_full() -> None:
    sha = "a" * 64
    full = {
        "state": "completed",
        "submission": {"sid": "sub-1", "max_score": 1000, "files": [{"sha256": sha}]},
        "file_infos": {sha: {"type": "text/plain"}, "b" * 64: {"type": "executable/windows/pe32"}},
        "results": {
            f"{sha}.YARA.v4_0.x": {"result": {"score": 100}, "response": {"service_name": "YARA"}},
            f"{sha}.AntiVirus.v4_0.y": {"result": {"score": 1000}},
        },
        "errors": {f"{sha}.Extract.v4_0.e": {}},
    }
    summary = {
        "tags": {
            "network.dynamic.domain": [["evil.com", "malicious"]],
            "av.virus_name": [["ClamAV.Eicar", "malicious"]],
        },
        "heuristics": {"malicious": [["AV.Detection", "AV.1", "TLP:C"]]},
    }
    d = summarize_submission(full, summary)
    assert d["verdict"] == "malicious"
    assert d["max_score"] == 1000
    assert d["sid"] == "sub-1"
    assert [s["name"] for s in d["flagged_services"]] == ["AntiVirus", "YARA"]  # sorted by score desc
    assert d["iocs"]["domains"] == ["evil.com"]
    assert d["antivirus"] == ["ClamAV.Eicar"]
    assert d["children"] == [{"sha256": "b" * 64, "type": "executable/windows/pe32"}]
    assert d["errored_services"] == ["Extract"]
    assert "AV.Detection" in d["heuristics"]


def test_summarize_submission_empty_is_safe() -> None:
    d = summarize_submission({}, {})
    assert d["verdict"] == "informative"
    assert d["services"] == []
    assert d["iocs"]["domains"] == []


def test_summarize_heuristics_flat_list_rows() -> None:
    # A flat list of rows must yield only the names (not IDs / TLP markings).
    summary = {"heuristics": [["AV.Detection", "AV.1", "TLP:C"], ["Net.Comms", "NET.2", "TLP:C"]]}
    d = summarize_submission({"submission": {"sid": "s", "max_score": 0}}, summary)
    assert d["heuristics"] == ["AV.Detection", "Net.Comms"]


def test_summarize_top_level_max_score_fallback() -> None:
    d = summarize_submission({"max_score": 1000}, {})
    assert d["max_score"] == 1000
    assert d["verdict"] == "malicious"


def test_summarize_skips_dotless_error_keys() -> None:
    d = summarize_submission({"errors": {"no_dot": {}, "x.Extract.v4.e": {}}}, {})
    assert d["errored_services"] == ["Extract"]
