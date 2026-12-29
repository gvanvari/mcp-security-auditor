import copy
import json
from unittest.mock import patch

import pytest


def _report():
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "example-scanner", "version": "1.2"}},
            "results": [{
                "ruleId": "EXAMPLE-001",
                "level": "warning",
                "message": {"text": "Review this finding."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/server.py"},
                        "region": {"startLine": 12},
                    }
                }],
                "suppressions": [{"kind": "inSource", "justification": "producer note"}],
            }],
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [{"message": {"text": "producer warning"}}],
            }],
        }],
    }


def test_parse_supported_result_preserves_provenance_without_trusting_completion():
    from mcp_auditor.importers.sarif import parse_sarif

    report = parse_sarif(json.dumps(_report()))
    assert report.schema_version == "1.0"
    assert report.status == "unverified"
    assert report.producer.name == "example-scanner"
    assert report.producer.version == "1.2"
    assert report.producer.execution_successful is True
    assert report.notifications == ["producer warning"]
    finding = report.findings[0]
    assert finding.rule_id == "EXAMPLE-001"
    assert finding.message == "Review this finding."
    assert finding.original_level == "warning"
    assert finding.normalized_severity is None
    assert finding.location.uri == "src/server.py"
    assert finding.location.line == 12
    assert finding.producer_suppressions[0].justification == "producer note"
    assert finding.suppressed is False


def test_missing_optional_fields_are_unknown_not_guessed():
    from mcp_auditor.importers.sarif import parse_sarif

    data = _report()
    data["runs"][0]["tool"]["driver"].pop("version")
    data["runs"][0].pop("invocations")
    finding = data["runs"][0]["results"][0]
    finding.pop("level")
    finding.pop("locations")
    finding.pop("suppressions")
    report = parse_sarif(json.dumps(data))
    assert report.producer.version is None
    assert report.producer.execution_successful is None
    assert report.findings[0].original_level is None
    assert report.findings[0].location is None
    assert report.findings[0].producer_suppressions == []
    assert report.status == "unverified"


@pytest.mark.parametrize(
    "change",
    ["version", "runs", "uri_base", "remote", "traversal", "rule_index", "control_uri", "bad_escape"],
)
def test_unsupported_sarif_is_explicitly_rejected(change):
    from mcp_auditor.importers.sarif import SARIFImportError, parse_sarif

    data = _report()
    result = data["runs"][0]["results"][0]
    artifact = result["locations"][0]["physicalLocation"]["artifactLocation"]
    if change == "version":
        data["version"] = "2.0.0"
    elif change == "runs":
        data["runs"].append(copy.deepcopy(data["runs"][0]))
    elif change == "uri_base":
        artifact["uriBaseId"] = "ROOT"
    elif change == "remote":
        artifact["uri"] = "https://example.invalid/server.py"
    elif change == "traversal":
        artifact["uri"] = "../server.py"
    elif change == "control_uri":
        artifact["uri"] = "src/\nserver.py"
    elif change == "bad_escape":
        artifact["uri"] = "src/%zzserver.py"
    else:
        result.pop("ruleId")
        result["ruleIndex"] = 0
    with pytest.raises(SARIFImportError):
        parse_sarif(json.dumps(data))


def test_malformed_and_oversized_input_is_rejected(monkeypatch):
    from mcp_auditor.importers import sarif

    with pytest.raises(sarif.SARIFImportError):
        sarif.parse_sarif("{")
    with pytest.raises(sarif.SARIFImportError, match="Duplicate"):
        sarif.parse_sarif('{"version":"2.1.0","version":"2.1.0","runs":[]}')
    monkeypatch.setattr(sarif, "MAX_SARIF_BYTES", 16)
    with pytest.raises(sarif.SARIFImportError, match="size"):
        sarif.parse_sarif(json.dumps(_report()))


def test_unknown_level_and_producer_failure_are_preserved():
    from mcp_auditor.importers.sarif import parse_sarif

    data = _report()
    data["runs"][0]["results"][0]["level"] = "custom-level"
    data["runs"][0]["invocations"][0]["executionSuccessful"] = False
    result = parse_sarif(json.dumps(data))
    assert result.findings[0].original_level == "custom-level"
    assert result.findings[0].normalized_severity is None
    assert result.producer.execution_successful is False
    assert result.status == "unverified"


def test_parser_never_opens_or_fetches_location():
    from mcp_auditor.importers.sarif import parse_sarif

    content = json.dumps(_report())
    with patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
         patch("socket.create_connection", side_effect=AssertionError("unexpected network access")):
        result = parse_sarif(content)
    assert result.findings[0].location.uri == "src/server.py"


@pytest.mark.parametrize("number", ["9" * 5000, "1e10000"], ids=["large-integer", "infinite-float"])
def test_extreme_json_numbers_are_explicitly_rejected(number):
    from mcp_auditor.importers.sarif import SARIFImportError, parse_sarif

    content = json.dumps(_report())[:-1] + ',"extra":' + number + "}"
    with pytest.raises(SARIFImportError):
        parse_sarif(content)
