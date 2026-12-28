"""Tests for provisional, one-to-one evaluation metrics."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcp_auditor.analyzer import Analyzer, scan_all
from mcp_auditor.extractors.threat_vector import (
    Confidence,
    EnrichedFinding,
    Severity,
    ThreatVector,
    ThreatVectorType,
)
from mcp_auditor.reporters.metrics_reporter import MetricsReporter

CORPUS_DIR = Path(__file__).parent.parent / "eval" / "corpus"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding(
    rule_id: str, severity: Severity = Severity.HIGH, location: str = "server.py:1"
) -> EnrichedFinding:
    vector = ThreatVector(
        rule_id=rule_id,
        type=ThreatVectorType.CMD_INJECTION,
        severity=severity,
        confidence=Confidence.PROPOSED,
        location=location,
        evidence="evidence",
        description="description",
    )
    return EnrichedFinding(
        vector=vector,
        rule_title="title",
        rule_description="description",
        rule_remediation="remediation",
        rule_references=[],
        routing="SELF_CONTAINED",
    )


def _extract_metric(html: str, label: str) -> str:
    match = re.search(
        r'metric-num">([^<]+)</div>\s*<div class="metric-label">' + re.escape(label),
        html,
    )
    assert match, f"metric '{label}' not found in report"
    return match.group(1)


class TestFindingMatching:
    def test_one_finding_cannot_match_two_expectations(self):
        report = MetricsReporter().generate(
            {"server.py": [_finding("MCP-CMI-001")]},
            {"server.py": [
                {"rule": "MCP-CMI-001", "line": 1},
                {"rule": "MCP-CMI-001", "line": 10},
            ]},
        )
        assert _extract_metric(report, "True Positives") == "1"
        assert _extract_metric(report, "False Negatives") == "1"
        assert _extract_metric(report, "Unexpected Findings") == "0"
        assert _extract_metric(report, "Recall") == "50.0%"

    def test_wrong_line_and_extra_same_rule_findings_are_unmatched(self):
        report = MetricsReporter().generate(
            {"server.py": [
                _finding("MCP-CMI-001", location="server.py:2"),
                _finding("MCP-CMI-001", location="server.py:3"),
            ]},
            {"server.py": [{"rule": "MCP-CMI-001", "line": 1}]},
        )
        assert _extract_metric(report, "True Positives") == "0"
        assert _extract_metric(report, "False Negatives") == "1"
        assert _extract_metric(report, "Unexpected Findings") == "2"
        assert "server.py:2" in report and "server.py:3" in report
        assert "triage" in report.lower()

    def test_matched_rule_does_not_hide_extra_finding_of_same_rule(self):
        report = MetricsReporter().generate(
            {"server.py": [
                _finding("MCP-CMI-001", location="server.py:1"),
                _finding("MCP-CMI-001", location="server.py:3"),
            ]},
            {"server.py": [{"rule": "MCP-CMI-001", "line": 1}]},
        )
        assert _extract_metric(report, "True Positives") == "1"
        assert _extract_metric(report, "Unexpected Findings") == "1"
        assert _extract_metric(report, "Precision") == "50.0%"

    def test_ranges_match_without_greedy_order_losing_a_valid_pair(self):
        report = MetricsReporter().generate(
            {"server.py": [
                _finding("MCP-CMI-001", location="server.py:1"),
                _finding("MCP-CMI-001", location="function:tool, docstring (line ~2)"),
            ]},
            {"server.py": [
                {"rule": "MCP-CMI-001", "line": 1, "end_line": 2},
                {"rule": "MCP-CMI-001", "line": 1},
            ]},
        )
        assert _extract_metric(report, "True Positives") == "2"
        assert _extract_metric(report, "False Negatives") == "0"
        assert _extract_metric(report, "Unexpected Findings") == "0"

    def test_unlabeled_and_unscanned_files_do_not_count_as_benign_or_missed(self):
        report = MetricsReporter().generate(
            {"unlabeled.py": [_finding("MCP-CMI-001")]},
            {"unscanned.py": [{"rule": "MCP-CMI-001", "line": 1}]},
        )
        assert _extract_metric(report, "Unexpected Findings") == "0"
        assert _extract_metric(report, "False Negatives") == "0"
        assert _extract_metric(report, "FP rate") == "—"
        assert "unlabeled.py" in report and "unscanned.py" in report
        assert "MCP-CMI-001" in report and "server.py:1" in report
        assert "unlabelled" in report.lower() and "not scanned" in report.lower()

    def test_unparseable_location_is_not_guessed_from_digits_in_path(self):
        report = MetricsReporter().generate(
            {"server.py": [_finding("MCP-CMI-001", location="tool2 unknown")]},
            {"server.py": [{"rule": "MCP-CMI-001", "line": 2}]},
        )
        assert _extract_metric(report, "True Positives") == "0"
        assert _extract_metric(report, "False Negatives") == "1"
        assert _extract_metric(report, "Unexpected Findings") == "1"
        assert "tool2 unknown" in report

    def test_files_are_matched_independently(self):
        report = MetricsReporter().generate(
            {"a.py": [], "b.py": [_finding("MCP-CMI-001")]},
            {"a.py": [{"rule": "MCP-CMI-001", "line": 1}], "b.py": []},
        )
        assert _extract_metric(report, "True Positives") == "0"
        assert _extract_metric(report, "False Negatives") == "1"
        assert _extract_metric(report, "Unexpected Findings") == "1"

    def test_empty_denominators_are_undefined(self):
        report = MetricsReporter().generate({}, {})
        assert _extract_metric(report, "Recall") == "—"
        assert _extract_metric(report, "Precision") == "—"
        assert _extract_metric(report, "FP rate") == "—"
        assert "no gaps or false positives detected" not in report.lower()

    @pytest.mark.parametrize("expectation", [
        {"rule": "MCP-CMI-001"},
        {"rule": "MCP-CMI-001", "line": 0},
        {"rule": "MCP-CMI-001", "line": 3, "end_line": 2},
        {"rule": "MCP-CMI-001", "line": True},
    ])
    def test_invalid_expected_locations_fail_explicitly(self, expectation):
        with pytest.raises(ValueError, match="server.py"):
            MetricsReporter().generate({"server.py": []}, {"server.py": [expectation]})


# ---------------------------------------------------------------------------
# TestOverallMetrics
# ---------------------------------------------------------------------------

class TestOverallMetrics:
    def setup_method(self):
        self.reporter = MetricsReporter()

    def test_perfect_match_100_precision_recall(self):
        scan_results = {"vuln": [_finding("MCP-CMI-001")]}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Recall") == "100.0%"
        assert _extract_metric(html, "Precision") == "100.0%"

    def test_missed_finding_lowers_recall(self):
        scan_results = {"vuln": []}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Recall") == "0.0%"

    def test_unexpected_finding_lowers_precision(self):
        scan_results = {"vuln": [_finding("MCP-CMI-001"), _finding("MCP-SSRF-001")]}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Precision") == "50.0%"

    def test_empty_input_undefined_metrics(self):
        html = self.reporter.generate({}, {})
        assert _extract_metric(html, "Recall") == "—"
        assert _extract_metric(html, "Precision") == "—"


# ---------------------------------------------------------------------------
# TestBenignFileHandling — the P2-6 bug fix
# ---------------------------------------------------------------------------

class TestBenignFileHandling:
    """Only explicitly empty expectations label a scanned file benign."""

    def setup_method(self):
        self.reporter = MetricsReporter()

    def test_fp_on_explicit_empty_expected_list_counts(self):
        scan_results = {"benign": [_finding("MCP-SHADOW-001")]}
        expected = {"benign": []}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Unexpected Findings") == "1"
        assert _extract_metric(html, "Precision") == "0.0%"

    def test_finding_on_unlabelled_file_is_not_scored(self):
        scan_results = {"benign": [_finding("MCP-SHADOW-001")]}
        expected: dict = {}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Unexpected Findings") == "0"
        assert "UNLABELLED" in html

    def test_clean_benign_file_no_fp(self):
        scan_results = {"benign": []}
        expected = {"benign": []}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "Unexpected Findings") == "0"
        assert _extract_metric(html, "Precision") == "—"

    def test_benign_fp_combines_with_real_vulnerability_precision(self):
        scan_results = {
            "vuln": [_finding("MCP-CMI-001")],
            "benign": [_finding("MCP-SHADOW-001")],
        }
        expected = {
            "vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}],
            "benign": [],
        }
        html = self.reporter.generate(scan_results, expected)
        # 1 TP, 1 FP → 50% precision. Pre-fix, "benign" would have been
        # stripped and this would incorrectly report 100%.
        assert _extract_metric(html, "Precision") == "50.0%"


# ---------------------------------------------------------------------------
# TestFPRate
# ---------------------------------------------------------------------------

class TestFPRate:
    def setup_method(self):
        self.reporter = MetricsReporter()

    def test_no_benign_files_zero_fp_rate(self):
        scan_results = {"vuln": [_finding("MCP-CMI-001")]}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "FP rate") == "—"

    def test_half_of_benign_files_flagged(self):
        scan_results = {
            "clean-a": [],
            "clean-b": [_finding("MCP-SHADOW-001")],
        }
        expected = {"clean-a": [], "clean-b": []}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "FP rate") == "50.0%"
        assert "1/2 benign files flagged" in html

    def test_files_with_expected_findings_excluded_from_fp_rate(self):
        # A file with real expected vulnerabilities is not a "benign file" —
        # it shouldn't count in the FP-rate denominator even if it also
        # fires an unexpected extra rule.
        scan_results = {"vuln": [_finding("MCP-CMI-001"), _finding("MCP-SSRF-001")]}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert _extract_metric(html, "FP rate") == "—"


# ---------------------------------------------------------------------------
# TestPerRuleBreakdown
# ---------------------------------------------------------------------------

class TestPerRuleBreakdown:
    def setup_method(self):
        self.reporter = MetricsReporter()

    def test_per_rule_table_present(self):
        scan_results = {"vuln": [_finding("MCP-CMI-001")]}
        expected = {"vuln": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}]}
        html = self.reporter.generate(scan_results, expected)
        assert "Per-Rule Breakdown" in html
        assert "MCP-CMI-001" in html

    def test_per_rule_precision_isolated_per_rule(self):
        scan_results = {
            "a": [_finding("MCP-CMI-001")],
            # "b" correctly fires its expected SSRF-001 but ALSO an
            # unexpected TPA-001 — a false positive attributable to
            # MCP-TPA-001 specifically, not to MCP-SSRF-001 or MCP-CMI-001.
            "b": [_finding("MCP-SSRF-001"), _finding("MCP-TPA-001")],
        }
        expected = {
            "a": [{"rule": "MCP-CMI-001", "line": 1, "severity": "HIGH"}],
            "b": [{"rule": "MCP-SSRF-001", "line": 1, "severity": "HIGH"}],
        }
        html = self.reporter.generate(scan_results, expected)
        # Overall precision should NOT bleed one rule's errors into another.
        table_match = re.search(r"<h2>Per-Rule Breakdown</h2>\s*(<table>.*?</table>)", html, re.S)
        assert table_match
        table = table_match.group(1)
        cmi_row = re.search(r"MCP-CMI-001.*?</tr>", table, re.S).group(0)
        ssrf_row = re.search(r"MCP-SSRF-001.*?</tr>", table, re.S).group(0)
        tpa_row = re.search(r"MCP-TPA-001.*?</tr>", table, re.S).group(0)
        assert "100.0%" in cmi_row
        assert "100.0%" in ssrf_row  # its expected finding fired correctly
        assert "0.0%" in tpa_row  # entirely unexpected → 0% precision

    def test_no_findings_at_all_shows_placeholder(self):
        html = self.reporter.generate({}, {})
        assert "No rules exercised" in html


# ---------------------------------------------------------------------------
# TestCorpusIntegration
# ---------------------------------------------------------------------------

class TestCorpusIntegration:
    """
    Runs the real analyzer against the real eval/corpus fixtures (no LLM) —
    the same inputs `mcp-auditor-all eval/corpus` uses — and checks the
    metrics report this produces.
    """

    def setup_method(self):
        self.analyzer = Analyzer()

    def _scan_corpus(self) -> dict[str, list[EnrichedFinding]]:
        results = {}
        for py_file in sorted(CORPUS_DIR.glob("*.py")):
            results[py_file.stem] = self.analyzer.analyze(str(py_file))
        return results

    def _load_expected(self) -> dict:
        import yaml
        raw = yaml.safe_load((CORPUS_DIR / "EXPECTED.yaml").read_text(encoding="utf-8")) or {}
        return {k.replace(".py", ""): v for k, v in raw.items()}

    def test_scan_all_renders_precision_and_recall(self):
        scan_results = self._scan_corpus()
        expected = self._load_expected()
        html = MetricsReporter().generate(scan_results, expected)
        assert "Recall" in html
        assert "Precision" in html
        assert "FP rate" in html

    def test_directory_cli_matches_relative_file_names_and_lines(self, tmp_path):
        (tmp_path / "server.py").write_text(
            'import os\nos.system("example")\n', encoding="utf-8"
        )
        (tmp_path / "unlabelled.py").write_text("value = 1\n", encoding="utf-8")
        (tmp_path / "EXPECTED.yaml").write_text(
            "server.py:\n  - rule: MCP-CMI-001\n    line: 2\n", encoding="utf-8"
        )
        output = tmp_path / "reports"
        result = CliRunner().invoke(
            scan_all, [str(tmp_path), "-o", str(output), "--fail-on", "none"]
        )
        assert result.exit_code == 0, result.output
        report = (output / "metrics-report.html").read_text(encoding="utf-8")
        assert _extract_metric(report, "True Positives") == "1"
        assert "unlabelled.py" in report and "UNLABELLED" in report

    def test_expected_rule_types_are_detected_in_each_corpus_file(self):
        # Preserve the detector regression independently of provisional metrics.
        scan_results = self._scan_corpus()
        expected = self._load_expected()
        for file_name, entries in expected.items():
            found = {finding.vector.rule_id for finding in scan_results[file_name]}
            for entry in entries:
                assert entry["rule"] in found, f"{file_name}: {entry['rule']}"

    def test_known_benign_fixtures_produce_at_most_one_finding_each(self):
        """
        Pins the exact known-FP-source behavior documented in EXPECTED.yaml:
        each benign fixture fires exactly the one downgraded (LOW/EXPERIMENTAL
        or MEDIUM/EXPERIMENTAL) finding it's meant to demonstrate, not more —
        so a regression that makes these noisier trips this test directly,
        independent of the aggregate precision threshold above.
        """
        for stem in (
            "benign-contact-info",
            "benign-notification",
            "benign-config-read",
            "benign-fixed-endpoint",
        ):
            findings = self.analyzer.analyze(str(CORPUS_DIR / f"{stem}.py"))
            assert len(findings) == 1, f"{stem}.py: expected 1 finding, got {len(findings)}"
            assert findings[0].vector.confidence == Confidence.EXPERIMENTAL

    def test_clean_body_fixture_produces_no_findings(self):
        findings = self.analyzer.analyze(str(CORPUS_DIR / "clean-body.py"))
        assert findings == []
