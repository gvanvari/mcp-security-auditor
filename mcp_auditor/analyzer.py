"""
Analyzer — main orchestrator for the MCP Security Auditor pipeline.

Phase 1: AST extraction (ASTExtractor + ToolDescriptionAnalyzer) — zero LLM
Phase 2: KB routing (KBRouter) — enriches ThreatVectors with rule metadata
Phase 3: LLM reasoning (optional provider) — only for NEEDS_* findings
Phase 4: Reporting (MarkdownReporter / SARIFReporter)

Entry point: mcp-auditor CLI via click.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Literal, Optional

import click
from pydantic import BaseModel, Field
from rich.console import Console

from mcp_auditor.kb.router import KBRouter
from mcp_auditor.extractors.ast_extractor import ASTExtractor, _MAX_FILE_SIZE_BYTES
from mcp_auditor.extractors.entry_points import EntryPointExtractor, ToolEntryPoint
from mcp_auditor.importers.sarif import SARIFImportError, import_sarif_file
from mcp_auditor.importers.tool_context import attach_tool_context
from mcp_auditor.extractors.threat_vector import EnrichedFinding, ScanResult, ThreatVector
from mcp_auditor.extractors.tool_description_analyzer import ToolDescriptionAnalyzer
from mcp_auditor.reasoner.llm_provider import (
    LLMBatchError,
    LLMConfigurationError,
    LLMProvider,
    LLMProviderError,
)
from mcp_auditor.reporters.markdown_reporter import MarkdownReporter
from mcp_auditor.reporters.sarif_reporter import SARIFReporter
from mcp_auditor.reporters.html_reporter import HTMLReporter
from mcp_auditor.reporters.json_reporter import JSONReporter
from mcp_auditor.reporters.comparison_reporter import ComparisonReporter
from mcp_auditor.reporters.metrics_reporter import MetricsReporter
from mcp_auditor.reporters.attack_surface_reporter import AttackSurfaceReporter
from mcp_auditor.suppression import (
    DEFAULT_BASELINE_PATH,
    apply_baseline,
    apply_inline_ignores,
    load_baseline,
    write_baseline,
)

console = Console(stderr=True)


class AnalysisResult(BaseModel):
    """Completion status and diagnostics for one analysis."""

    id: str
    status: Literal["complete", "partial", "failed", "skipped", "unsupported"]
    required: bool
    messages: List[str] = Field(default_factory=list)


class ScanEnvelope(BaseModel):
    """Status-bearing result of a single-file native scan."""

    schema_version: Literal["1.0"] = "1.0"
    file_path: str
    status: Literal["complete", "partial", "failed", "skipped", "unsupported"]
    analyses: List[AnalysisResult]
    findings: List[EnrichedFinding]
    entry_points: List[ToolEntryPoint] = Field(default_factory=list)


class IncompleteScanError(RuntimeError):
    """Raised by the list API when required analysis did not complete."""

    def __init__(self, result: ScanEnvelope) -> None:
        self.result = result
        super().__init__(f"Scan incomplete ({result.status}): {result.file_path}")


def _aggregate_status(
    analyses: List[AnalysisResult], has_findings: bool = False
) -> Literal["complete", "partial", "failed", "skipped", "unsupported"]:
    required = [analysis for analysis in analyses if analysis.required]
    if required and all(analysis.status == "complete" for analysis in required):
        return "complete"
    if has_findings or any(analysis.status in ("complete", "partial") for analysis in required):
        return "partial"
    if required and all(analysis.status == "skipped" for analysis in required):
        return "skipped"
    if required and any(analysis.status == "unsupported" for analysis in required) and all(
        analysis.status in ("skipped", "unsupported") for analysis in required
    ):
        return "unsupported"
    return "failed"


def _dedup_vectors(vectors: List[ThreatVector]) -> List[ThreatVector]:
    """
    P3-1: Drop exact duplicates by (location, rule_id), keeping the first
    occurrence's ordering. AST extraction and docstring extraction run
    independently and can both fire on the same line for the same rule.
    """
    seen: set[tuple[str, str]] = set()
    deduped: List[ThreatVector] = []
    for vector in vectors:
        key = (vector.location, vector.rule_id)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(vector)
    return deduped


class Analyzer:
    """
    Orchestrates all 4 phases for a single Python file.

    An injected provider enables LLM reasoning. Otherwise it is optional and
    activated when api_key is provided to scan() or analyze().
    """

    def __init__(
        self, kb_dir: Optional[str] = None, *, provider: Optional[LLMProvider] = None
    ) -> None:
        _kb_dir = Path(kb_dir) if kb_dir else Path(__file__).parent / "kb"
        self._router = KBRouter(kb_dir=_kb_dir)
        self._ast_extractor = ASTExtractor()
        self._desc_analyzer = ToolDescriptionAnalyzer()
        self._provider = provider

    def analyze(
        self,
        file_path: str,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        *,
        components: Optional[set[str]] = None,
    ) -> List[EnrichedFinding]:
        """
        Run the full pipeline, raising if required analysis is incomplete.

        Returns list[EnrichedFinding] sorted CRITICAL → LOW.
        LLM phase is skipped unless a provider or api_key is supplied.
        """
        result = self.scan(file_path, api_key=api_key, model=model, components=components)
        if result.status != "complete":
            raise IncompleteScanError(result)
        return result.findings

    def scan(
        self,
        file_path: str,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        *,
        components: Optional[set[str]] = None,
    ) -> ScanEnvelope:
        """Run the pipeline and return findings with per-analysis status."""
        if self._provider is not None and (api_key is not None or model is not None):
            raise ValueError("An injected provider cannot be combined with api_key or model")

        # Phase 1 — extraction (two extractors, results merged)
        def extract(extractor: ASTExtractor | ToolDescriptionAnalyzer) -> ScanResult:
            try:
                return extractor.analyze(file_path)
            except UnicodeError:
                return ScanResult(
                    file_path=file_path,
                    parse_status="failed",
                    parse_warning="Could not decode source file as UTF-8.",
                )
            except OSError as exc:
                return ScanResult(
                    file_path=file_path,
                    parse_status="failed",
                    parse_warning=f"Could not read source file ({type(exc).__name__}).",
                )

        selected = {"ast", "tool_descriptions"} if components is None else set(components)
        results = []
        statuses: dict[str, Literal["complete", "partial", "failed"]] = {
            "ok": "complete",
            "partial": "partial",
            "failed": "failed",
        }
        analyses = []
        for analysis_id, extractor in (
            ("ast", self._ast_extractor),
            ("tool_descriptions", self._desc_analyzer),
        ):
            if analysis_id in selected:
                result = extract(extractor)
                results.append(result)
                analyses.append(AnalysisResult(
                    id=analysis_id,
                    status=statuses[result.parse_status],
                    required=True,
                    messages=[result.parse_warning] if result.parse_warning else [],
                ))
            else:
                analyses.append(AnalysisResult(
                    id=analysis_id, status="skipped", required=True,
                    messages=["Analysis was not selected."],
                ))

        entry_points: List[ToolEntryPoint] = []
        if "metadata" in selected:
            metadata_error = None
            try:
                if Path(file_path).stat().st_size > _MAX_FILE_SIZE_BYTES:
                    metadata_error = "Source file exceeds the scan size limit."
                else:
                    entry_points = EntryPointExtractor().extract(file_path, strict=True)
            except SyntaxError:
                metadata_error = "Could not parse source file (SyntaxError)."
            except UnicodeError:
                metadata_error = "Could not decode source file as UTF-8."
            except OSError as exc:
                metadata_error = f"Could not read source file ({type(exc).__name__})."
            if metadata_error:
                analyses.append(AnalysisResult(
                    id="metadata", status="failed", required=True,
                    messages=[metadata_error],
                ))
            else:
                analyses.append(AnalysisResult(id="metadata", status="complete", required=True))
        for component in sorted(selected - {"ast", "tool_descriptions", "metadata"}):
            analyses.append(AnalysisResult(
                id=component, status="unsupported", required=True,
                messages=["Unknown analysis component."],
            ))

        # P3-1: the two extractors can independently flag the same sink
        # (e.g. a docstring-level pattern that also matches an AST rule at
        # the same line) — dedup by (location, rule_id) before routing so
        # the same finding never appears twice in a report.
        combined_vectors = _dedup_vectors(
            [finding for result in results for finding in result.findings]
        )

        # Build a merged ScanResult for the router
        merged = ScanResult(
            file_path=file_path,
            findings=combined_vectors,
            parse_status=results[0].parse_status if results else "failed",
        )

        # Phase 2 — KB routing
        enriched: List[EnrichedFinding] = self._router.route(merged)

        # Phase 3 — LLM reasoning (optional)
        llm_requested = self._provider is not None or api_key is not None
        if llm_requested and (
            enriched or any(result.parse_status != "failed" for result in results)
        ):
            eligible = [f for f in enriched if f.effective_routing in LLMProvider._NEEDS_LLM]
            try:
                provider = self._provider
                if provider is None:
                    from mcp_auditor.reasoner.claude_provider import ClaudeProvider

                    provider = ClaudeProvider(
                        api_key=api_key, model=model if model is not None else "claude-haiku-4-5"
                    )
                analyzed = provider.analyze_batch(eligible)
            except (LLMProviderError, TimeoutError) as exc:
                completed = exc.completed if isinstance(exc, LLMBatchError) else []
                if len(completed) > len(eligible):
                    raise ValueError("LLM provider returned too many partial findings") from None
                if isinstance(exc, LLMBatchError):
                    failure_kind = exc.failure_kind
                elif isinstance(exc, TimeoutError):
                    failure_kind = "timeout"
                elif isinstance(exc, LLMConfigurationError):
                    failure_kind = "configuration"
                else:
                    failure_kind = "provider"
                if failure_kind == "timeout":
                    message = "LLM enrichment timed out."
                elif failure_kind == "configuration":
                    message = "LLM authentication or configuration failed; check API credentials."
                else:
                    message = "LLM provider failed to complete enrichment."
                analyses.append(
                    AnalysisResult(
                        id="llm",
                        status="partial" if completed else "failed",
                        required=True,
                        messages=[message],
                    )
                )
                analyzed = completed
            else:
                if len(analyzed) != len(eligible):
                    raise ValueError("LLM provider must return one finding per eligible finding")
                analyses.append(AnalysisResult(id="llm", status="complete", required=True))
            analyzed_iter = iter(analyzed)
            enriched = [
                next(analyzed_iter, f) if f.effective_routing in LLMProvider._NEEDS_LLM else f
                for f in enriched
            ]
        elif llm_requested:
            analyses.append(
                AnalysisResult(
                    id="llm",
                    status="skipped",
                    required=True,
                    messages=["LLM enrichment was not run because security analysis did not complete."],
                )
            )
        else:
            analyses.append(
                AnalysisResult(
                    id="llm",
                    status="skipped",
                    required=False,
                    messages=["LLM enrichment was not requested."],
                )
            )

        # Sort CRITICAL first
        _order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        enriched.sort(key=lambda f: _order.get(f.vector.severity.value, 9))

        return ScanEnvelope(
            file_path=file_path,
            status=_aggregate_status(analyses, has_findings=bool(enriched)),
            analyses=analyses,
            findings=enriched,
            entry_points=entry_points,
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# Lower rank == more severe. Used by --fail-on to compare against a threshold.
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_FAIL_ON_CHOICES = ["critical", "high", "medium", "low", "none"]


def _exceeds_threshold(findings: List[EnrichedFinding], fail_on: str) -> bool:
    """
    True if any reachable-or-unknown, non-suppressed finding (P1-3, P2-2)
    meets or exceeds the --fail-on severity threshold. 'none' never fails.
    """
    if fail_on == "none":
        return False
    threshold_rank = _SEVERITY_RANK[fail_on.upper()]
    return any(
        _SEVERITY_RANK[f.vector.severity.value] <= threshold_rank
        and f.vector.reachability in ("reachable", "unknown")
        and not f.suppressed
        for f in findings
    )


def _scan_notifications(result: ScanEnvelope) -> List[str]:
    messages = [f"Scan incomplete ({result.status})."]
    for analysis in result.analyses:
        if analysis.required and analysis.status != "complete":
            details = analysis.messages or ["No further details available."]
            messages.extend(
                f"{analysis.id} ({analysis.status}): {message}" for message in details
            )
    return messages


def _load_requested_baseline(baseline_path: Optional[str]) -> Optional[set[str]]:
    if not baseline_path:
        return None
    if not Path(baseline_path).exists():
        console.print(f"[yellow]Baseline file not found:[/yellow] {baseline_path} (treating as empty)")
    return load_baseline(baseline_path)


def _apply_suppressions(
    findings: List[EnrichedFinding],
    file_path: str,
    scan_status: str,
    baseline: Optional[set[str]],
) -> tuple[List[EnrichedFinding], List[str]]:
    messages = []
    if findings:
        try:
            findings = apply_inline_ignores(findings, file_path)
        except UnicodeError:
            if scan_status == "complete":
                raise
            messages.append("Could not read inline ignores as UTF-8; findings remain unsuppressed.")
    if baseline is not None:
        findings = apply_baseline(findings, file_path, baseline)
    return findings, messages


@click.command()
@click.argument("file", type=click.Path(exists=True), required=False)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["markdown", "sarif", "html", "json", "both"], case_sensitive=False),
    default="markdown",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option("--sarif-output", type=click.Path(), default=None, hidden=True)
@click.option(
    "--llm/--no-llm",
    default=False,
    show_default=True,
    help="Enable LLM enrichment via ANTHROPIC_API_KEY.",
)
@click.option(
    "--model",
    default="claude-haiku-4-5",
    show_default=True,
    help="Claude model to use for LLM enrichment.",
)
@click.option(
    "--fail-on",
    type=click.Choice(_FAIL_ON_CHOICES, case_sensitive=False),
    default="high",
    show_default=True,
    help="Minimum severity that causes a non-zero exit code. 'none' disables the finding gate.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(),
    default=None,
    help=f"Path to a baseline file of accepted findings (default: {DEFAULT_BASELINE_PATH}). "
    "Findings matching the baseline are suppressed (still shown, marked) and excluded from CI failure.",
)
@click.option(
    "--write-baseline",
    "write_baseline_flag",
    is_flag=True,
    default=False,
    help="Write current findings to the baseline file (see --baseline) instead of reporting, then exit.",
)
@click.option(
    "--import-sarif",
    "sarif_path",
    type=click.Path(),
    default=None,
    help="Import a supported pre-generated SARIF report (JSON output only).",
)
@click.option(
    "--mcp-context-root",
    type=click.Path(exists=True, file_okay=False),
    default=None,
    help="Associate imported source locations with candidate tools under this root.",
)
def main(
    file: Optional[str],
    output_format: str,
    output: Optional[str],
    sarif_output: Optional[str],
    llm: bool,
    model: str,
    fail_on: str,
    baseline_path: Optional[str],
    write_baseline_flag: bool,
    sarif_path: Optional[str],
    mcp_context_root: Optional[str],
) -> None:
    """Audit an MCP server Python file for security threats."""

    if sarif_output is not None:
        if output_format not in ("markdown", "html") or write_baseline_flag:
            raise click.UsageError("--sarif-output requires a Markdown or HTML report.")
        if output is not None and Path(output).resolve() == Path(sarif_output).resolve():
            raise click.UsageError("Human and SARIF output paths must differ.")
    if file is None and sarif_path is None:
        raise click.UsageError("Provide a source file or --import-sarif.")
    if sarif_path and output_format != "json":
        raise click.UsageError("--import-sarif requires --format json.")
    if mcp_context_root is not None and not sarif_path:
        raise click.UsageError("--mcp-context-root requires --import-sarif.")
    if sarif_path and write_baseline_flag:
        raise click.UsageError("Cannot write a baseline while importing unverified results.")
    if file is None and (llm or baseline_path):
        raise click.UsageError("--llm and --baseline require a native source file.")

    imported = None
    if sarif_path:
        try:
            imported = import_sarif_file(sarif_path)
        except SARIFImportError as exc:
            raise click.ClickException(str(exc)) from exc
        if mcp_context_root is not None:
            imported = attach_tool_context(imported, mcp_context_root)
        console.print("Imported scan completion is unverified.", style="yellow")
    if file is None:
        if imported is None:
            raise click.UsageError("Provide a source file or --import-sarif.")
        report = JSONReporter().generate_combined(None, [imported])
        _write_or_print(report, output)
        sys.exit(3)

    api_key: Optional[str] = None
    if llm:
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")

    console.print(f"[bold]Scanning[/bold] {file}...", style="blue")

    analyzer = Analyzer()
    result = analyzer.scan(file, api_key=api_key, model=model)
    findings = result.findings
    notifications = _scan_notifications(result) if result.status != "complete" else []
    for notification in notifications:
        console.print(notification, style="yellow", markup=False)

    baseline = _load_requested_baseline(baseline_path if not write_baseline_flag else None)
    findings, suppression_messages = _apply_suppressions(findings, file, result.status, baseline)
    notifications.extend(suppression_messages)
    for message in suppression_messages:
        console.print(message, style="yellow", markup=False)

    effective_baseline_path = baseline_path or DEFAULT_BASELINE_PATH

    if write_baseline_flag and result.status == "complete":
        written = write_baseline(findings, file, effective_baseline_path)
        console.print(
            f"[green]Baseline written[/green] to {effective_baseline_path} "
            f"({written} finding(s))."
        )
        return
    if write_baseline_flag:
        console.print("Baseline not written: scan is incomplete.", style="yellow")

    if not findings and result.status == "complete":
        if imported is not None:
            console.print("No native findings detected.")
        else:
            console.print("[green]No findings detected.[/green]")
    elif findings:
        suppressed_count = sum(1 for f in findings if f.suppressed)
        category = "native " if imported is not None else ""
        summary = f"Found [bold red]{len(findings)}[/bold red] {category}finding(s)"
        if suppressed_count:
            summary += f", [dim]{suppressed_count} suppressed[/dim]"
        console.print(summary + ".")

    # Reporters handle an empty findings list on their own (a valid empty
    # SARIF log, an "empty" HTML/Markdown report) — always route through them
    # so --format is honored (in particular --format sarif) even when clean.

    if sarif_output is not None:
        sarif = SARIFReporter().generate(
            findings, file_path=file, scan_status=result.status, notifications=notifications
        )
        _write_or_print(sarif, sarif_output)

    try:
        if output_format in ("markdown", "both"):
            md = MarkdownReporter().generate(findings, file_path=file, scan_status=result.status)
            _write_or_print(md, output if output_format == "markdown" else None)

        if output_format == "html":
            report = HTMLReporter().generate(findings, file_path=file, scan_status=result.status)
            _write_or_print(report, output)
    except (OSError, ValueError, RuntimeError) as exc:
        if sarif_output is None:
            raise
        console.print(f"Human-readable report failed ({type(exc).__name__}).", style="red")
        sys.exit(5 if result.status != "complete" else 4)

    if output_format == "json":
        json_result = result.model_copy(update={"findings": findings})
        report = (
            JSONReporter().generate_combined(json_result, [imported])
            if imported else JSONReporter().generate(json_result)
        )
        _write_or_print(report, output)

    if output_format in ("sarif", "both"):
        sarif = SARIFReporter().generate(
            findings, file_path=file, scan_status=result.status, notifications=notifications
        )
        sarif_out = output if output_format == "sarif" else (
            output.replace(".md", ".sarif") if output else None
        )
        _write_or_print(sarif, sarif_out)

    # Exit code 1 when a reachable-or-unknown, non-suppressed finding (P1-3,
    # P2-2) meets or exceeds --fail-on (P2-3, default HIGH — unchanged from
    # prior hardcoded behavior). constant-reachability findings and suppressed
    # findings (inline ignore or baseline) are reported but never fail CI.
    if result.status != "complete" or imported is not None:
        sys.exit(3)
    if _exceeds_threshold(findings, fail_on):
        sys.exit(1)


def _write_or_print(content: str, path: Optional[str]) -> None:
    if path:
        Path(path).write_text(content, encoding="utf-8")
        console.print(f"[dim]Written to {path}[/dim]")
    else:
        click.echo(content)


# Directories never part of an MCP server's own code — used by scan_all and tests.
_EXCLUDED_DIRS_SET: frozenset[str] = frozenset({
    ".venv", "venv", "env",
    "__pycache__", ".git",
    "node_modules",
    "tests", "test",
    "build", "dist",
    "site-packages",
})


@click.command()
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--output-dir", "-o",
    type=click.Path(),
    default="eval/results/corpus",
    show_default=True,
    help="Directory to write reports into.",
)
@click.option(
    "--llm/--no-llm",
    default=False,
    show_default=True,
    help="Enable LLM enrichment via ANTHROPIC_API_KEY.",
)
@click.option(
    "--model",
    default="claude-haiku-4-5",
    show_default=True,
    help="Claude model for LLM enrichment.",
)
@click.option(
    "--fail-on",
    type=click.Choice(_FAIL_ON_CHOICES, case_sensitive=False),
    default="high",
    show_default=True,
    help="Minimum severity (across all scanned files) that causes a non-zero exit code. 'none' disables the finding gate.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(),
    default=None,
    help="Path to a baseline file of accepted findings.",
)
def scan_all(
    directory: str,
    output_dir: str,
    llm: bool,
    model: str,
    fail_on: str,
    baseline_path: Optional[str],
) -> None:
    """Scan all .py files in DIRECTORY (recursively) and produce individual + comparison reports.

    Excluded directories: .venv, venv, env, __pycache__, .git, node_modules,
    tests, test, build, dist, site-packages.

    Note: analysis is intra-file only — cross-file data flows are not tracked.
    """
    api_key: Optional[str] = None
    if llm:
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    root = Path(directory).resolve()

    discovery_errors: List[OSError] = []
    py_files: List[Path] = []
    for directory_path, dirnames, filenames in os.walk(root, onerror=discovery_errors.append):
        dirnames[:] = [name for name in dirnames if name not in _EXCLUDED_DIRS_SET]
        py_files.extend(
            Path(directory_path) / name
            for name in [*dirnames, *filenames]
            if name.endswith(".py")
        )
    py_files.sort()
    for error in discovery_errors:
        console.print(
            f"Could not enumerate {error.filename or root} ({type(error).__name__}).",
            style="yellow",
            markup=False,
        )
    if not py_files:
        if discovery_errors:
            console.print(
                "Directory scan incomplete (failed); existing reports were not updated "
                "and may be stale.",
                style="yellow",
            )
            sys.exit(3)
        if llm and not api_key:
            console.print(
                "LLM authentication or configuration failed; check API credentials.",
                style="yellow",
            )
            sys.exit(3)
        console.print(f"[yellow]No .py files found in {directory}[/yellow]")
        return

    analyzer = Analyzer()
    html_reporter = HTMLReporter()
    baseline = _load_requested_baseline(baseline_path)
    all_results: dict = {}
    file_analyses: List[AnalysisResult] = []
    if discovery_errors:
        file_analyses.append(
            AnalysisResult(id="file_discovery", status="failed", required=True)
        )

    for py_file in py_files:
        rel = py_file.relative_to(root)
        # Use relative path as key so subdirectory files are distinguishable
        result_key = str(rel)
        console.print(f"  Scanning [bold]{rel}[/bold]...", style="blue")
        scan_path = os.path.join(directory, str(rel))
        result = analyzer.scan(scan_path, api_key=api_key, model=model)
        findings, suppression_messages = _apply_suppressions(
            result.findings, scan_path, result.status, baseline
        )
        all_results[result_key] = findings
        file_analyses.append(
            AnalysisResult(id=result_key, status=result.status, required=True)
        )
        if result.status != "complete":
            for notification in _scan_notifications(result):
                console.print(f"  {rel}: {notification}", style="yellow", markup=False)
        for message in suppression_messages:
            console.print(f"  {rel}: {message}", style="yellow", markup=False)

        # Individual HTML report — mirror subdir structure under output_dir
        report_stem = str(rel).replace("/", "__").replace("\\", "__").replace(".py", "")
        report_path = out / f"{report_stem}-report.html"
        report_path.write_text(
            html_reporter.generate(
                findings, file_path=scan_path, scan_status=result.status
            ),
            encoding="utf-8",
        )
        console.print(f"    → {report_path} ({len(findings)} findings)", style="dim")

    overall_status = _aggregate_status(
        file_analyses, has_findings=any(all_results.values())
    )
    if overall_status != "complete":
        console.print(
            f"Directory scan incomplete ({overall_status}); individual reports are available. "
            "Comparison, attack-surface, and metrics reports were not updated and may be stale.",
            style="yellow",
            markup=False,
        )
        sys.exit(3)

    # Comparison report across all MCPs
    comparison_path = out / "comparison-report.html"
    comparison_path.write_text(
        ComparisonReporter().generate(all_results),
        encoding="utf-8",
    )

    # Attack-surface map (P2-7) — per-tool entry points and the sinks they reach
    attack_surface_path = out / "attack-surface.md"
    attack_surface_path.write_text(
        AttackSurfaceReporter().generate(all_results, root),
        encoding="utf-8",
    )

    # Metrics / validation report — only if EXPECTED.yaml exists next to the scanned dir
    expected_yaml = root / "EXPECTED.yaml"
    if expected_yaml.exists():
        import yaml
        expected = yaml.safe_load(expected_yaml.read_text(encoding="utf-8")) or {}
        # Preserve explicit benign labels; absent entries remain unlabelled.
        metrics_path = out / "metrics-report.html"
        metrics_path.write_text(
            MetricsReporter().generate(all_results, expected),
            encoding="utf-8",
        )
        console.print(f"[dim]Metrics:    {metrics_path}[/dim]")

    total = sum(len(v) for v in all_results.values())
    console.print(
        f"\n[green]Done.[/green] Scanned {len(py_files)} file(s) across {root.name}/, "
        f"{total} total finding(s)."
    )
    console.print(f"[dim]Reports:    {out}/[/dim]")
    console.print(f"[dim]Comparison: {comparison_path}[/dim]")
    console.print(f"[dim]Attack surface: {attack_surface_path}[/dim]")
    console.print(
        f"[dim]Note: analysis boundary is intra-file; "
        f"cross-file data flows are not tracked.[/dim]"
    )

    # Exit code 1 when any scanned file has a reachable-or-unknown finding
    # (P1-3) meeting or exceeding --fail-on (P2-3, default HIGH).
    all_findings = [f for findings in all_results.values() for f in findings]
    if _exceeds_threshold(all_findings, fail_on):
        sys.exit(1)
