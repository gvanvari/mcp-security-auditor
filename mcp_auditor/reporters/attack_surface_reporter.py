"""
AttackSurfaceReporter — P2-7 attack-surface map (code-KB bridge).

Reports are per-finding; this renders a per-package overview of findings
attributed to @mcp.tool() entry points and their heuristic reachability.
It does not establish that a tool is safe or that a flow is exploitable.

Attribution is line-range containment: a finding's "file:line" location
falls inside an entry point's [lineno, end_lineno] span. Findings outside
every entry point's span are reported separately.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from mcp_auditor.extractors.entry_points import EntryPointExtractor, ToolEntryPoint
from mcp_auditor.extractors.threat_vector import EnrichedFinding, Severity

_STATUS_HIGH_RISK = "🔴 High-risk"
_STATUS_REVIEW = "🟡 Review"
_STATUS_NO_FINDINGS = "No findings detected"
_STATUS_SUPPRESSED_ONLY = "Suppressed findings only"

_DANGEROUS_SEVERITIES = {Severity.CRITICAL, Severity.HIGH}


def _finding_status(findings: List[EnrichedFinding]) -> str:
    """
    Summarize attributed findings without treating their absence as trust.

    High-risk requires an unsuppressed CRITICAL/HIGH finding marked reachable;
    other unsuppressed findings require review. Reachability is heuristic.
    """
    if not findings:
        return _STATUS_NO_FINDINGS
    live = [f for f in findings if not f.suppressed]
    if not live:
        return _STATUS_SUPPRESSED_ONLY
    if any(
        f.vector.reachability == "reachable" and f.vector.severity in _DANGEROUS_SEVERITIES
        for f in live
    ):
        return _STATUS_HIGH_RISK
    return _STATUS_REVIEW


def _finding_line(finding: EnrichedFinding) -> int:
    try:
        return int(finding.vector.location.rsplit(":", 1)[-1])
    except ValueError:
        return -1


class AttackSurfaceReporter:
    """
    Renders a Markdown attack-surface map from a package scan.

    Input mirrors scan_all's own accumulator:
      scan_results: {rel_path_str: [EnrichedFinding, ...]}
      root:         the resolved directory scan_all walked (rel_path is
                     relative to this — needed to re-parse each file for
                     its entry points)
    """

    def generate(self, scan_results: Dict[str, List[EnrichedFinding]], root: Path) -> str:
        extractor = EntryPointExtractor()
        lines: List[str] = ["# Attack Surface Map", ""]
        lines.append(
            "Detected tool entry points and findings attributed by source-line "
            "range. Categories summarize unsuppressed findings and heuristic "
            "reachability; they do not establish trust or absence of risk."
        )
        lines.append("")

        total_entry_points = 0
        total_high_risk = 0

        for rel_path in sorted(scan_results.keys()):
            findings = scan_results[rel_path]
            entry_points = extractor.extract(str(root / rel_path))
            if not entry_points:
                continue

            lines.append(f"## `{rel_path}`")
            lines.append("")
            lines.append("| Tool | Parameters | Attributed Findings | Summary |")
            lines.append("|------|------------|------------------|-------------|")

            attributed_lines: set[int] = set()

            for ep in sorted(entry_points, key=lambda e: e.lineno):
                ep_findings = [f for f in findings if ep.contains_line(_finding_line(f))]
                attributed_lines.update(_finding_line(f) for f in ep_findings)

                params = ", ".join(ep.params) if ep.params else "—"
                if ep_findings:
                    sinks = ", ".join(
                        f"`{f.vector.rule_id}`" + ("" if not f.suppressed else " (suppressed)")
                        for f in sorted(ep_findings, key=lambda f: f.vector.rule_id)
                    )
                else:
                    sinks = "—"

                status = _finding_status(ep_findings)
                total_entry_points += 1
                if status == _STATUS_HIGH_RISK:
                    total_high_risk += 1

                lines.append(f"| `{ep.name}` | {params} | {sinks} | {status} |")

            lines.append("")

            # Findings outside every entry point's line range are unattributed.
            unattributed = [
                f for f in findings if _finding_line(f) not in attributed_lines
            ]
            if unattributed:
                lines.append(
                    "_Findings outside tool line ranges (not attributed to a specific tool):_"
                )
                for f in sorted(unattributed, key=lambda f: f.vector.rule_id):
                    lines.append(f"- `{f.vector.rule_id}` at `{f.vector.location}`")
                lines.append("")

        lines.append("---")
        lines.append("")
        lines.append(
            f"**{total_entry_points}** entry point(s) mapped, "
            f"**{total_high_risk}** high-risk."
        )

        return "\n".join(lines)
