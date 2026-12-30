"""Versioned JSON representation of a native scan."""

from __future__ import annotations

import re
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel

from mcp_auditor.importers.sarif import ImportedScan
from mcp_auditor.suppression import compute_fingerprint

if TYPE_CHECKING:
    from mcp_auditor.analyzer import ScanEnvelope
    from mcp_auditor.extractors.threat_vector import EnrichedFinding


class JSONSource(BaseModel):
    name: str
    version: str | None
    revision: str | None


class JSONAnalysis(BaseModel):
    id: str
    status: Literal["complete", "partial", "failed", "skipped", "unsupported"]
    required: bool
    messages: list[str]


class JSONSeverity(BaseModel):
    original: str | None
    normalized: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None


class JSONLocation(BaseModel):
    path: str
    line: int | None
    raw: str


class JSONSuppression(BaseModel):
    suppressed: bool
    reason: str | None


class JSONFingerprint(BaseModel):
    version: Literal[1]
    value: str


class JSONOWASP(BaseModel):
    identifier: str
    edition: str | None
    source: str | None


class JSONFinding(BaseModel):
    rule_id: str
    source: str
    severity: JSONSeverity
    confidence: str | None
    reachability: str | None
    location: JSONLocation
    description: str
    remediation: str
    cwe: str | None
    suppression: JSONSuppression
    fingerprint: JSONFingerprint
    llm_analysis: str | None
    owasp: JSONOWASP | None = None


class JSONScanReport(BaseModel):
    schema_version: Literal["1.0"]
    source: JSONSource
    file_path: str
    status: Literal["complete", "partial", "failed", "skipped", "unsupported"]
    analyses: list[JSONAnalysis]
    findings: list[JSONFinding]


class JSONCombinedReport(BaseModel):
    schema_version: Literal["1.0"]
    status: Literal["unverified", "partial"]
    native_scan: JSONScanReport | None
    imports: list[ImportedScan]


def _line_number(location: str, file_path: str) -> int | None:
    if location.startswith(f"{file_path}:"):
        suffix = location[len(file_path) + 1:]
        if suffix.isdecimal() and int(suffix) > 0:
            return int(suffix)
    match = re.fullmatch(r"line ([1-9]\d*)", location)
    return int(match.group(1)) if match else None


def _owasp_reference(finding: EnrichedFinding) -> JSONOWASP | None:
    identifier = finding.vector.owasp_llm
    if identifier is None:
        return None
    verified = bool(finding.rule_owasp_edition and finding.rule_owasp_source)
    return JSONOWASP(
        identifier=identifier,
        edition=finding.rule_owasp_edition if verified else None,
        source=finding.rule_owasp_source if verified else None,
    )


class JSONReporter:
    def generate_combined(
        self, result: ScanEnvelope | None, imports: list[ImportedScan]
    ) -> str:
        if not imports:
            raise ValueError("At least one imported report is required.")
        native = JSONScanReport.model_validate_json(self.generate(result)) if result else None
        combined = JSONCombinedReport(
            schema_version="1.0",
            status="partial" if result is not None and result.status != "complete" else "unverified",
            native_scan=native,
            imports=imports,
        )
        return combined.model_dump_json(indent=2)

    def generate(self, result: ScanEnvelope, *, revision: str | None = None) -> str:
        try:
            tool_version = version("mcp-security-auditor")
        except PackageNotFoundError:
            tool_version = None

        report = JSONScanReport(
            schema_version="1.0",
            source=JSONSource(
                name="mcp-security-auditor", version=tool_version, revision=revision
            ),
            file_path=result.file_path,
            status=result.status,
            analyses=[JSONAnalysis(**analysis.model_dump()) for analysis in result.analyses],
            findings=[
                JSONFinding(
                    rule_id=finding.vector.rule_id,
                    source=finding.vector.source,
                    severity=JSONSeverity(
                        original=None, normalized=finding.vector.severity.value
                    ),
                    confidence=finding.vector.confidence.value,
                    reachability=finding.vector.reachability,
                    location=JSONLocation(
                        path=result.file_path,
                        line=_line_number(finding.vector.location, result.file_path),
                        raw=finding.vector.location,
                    ),
                    description=finding.vector.description,
                    remediation=finding.rule_remediation,
                    cwe=finding.rule_cwe,
                    suppression=JSONSuppression(
                        suppressed=finding.suppressed, reason=finding.suppression_reason
                    ),
                    fingerprint=JSONFingerprint(
                        version=1, value=compute_fingerprint(finding, result.file_path)
                    ),
                    llm_analysis=finding.llm_analysis,
                    owasp=_owasp_reference(finding),
                )
                for finding in result.findings
            ],
        )
        return report.model_dump_json(indent=2)
