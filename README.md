# MCP Security Auditor

[![CI](https://github.com/gvanvari/mcp-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/gvanvari/mcp-security-auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Static security analysis for Model Context Protocol (MCP) servers. Identifies
Python source patterns associated with risks such as tool poisoning, SSRF,
command injection, and secret exposure.

**[Architecture & Demo →](https://gvanvari.github.io/mcp-security-auditor/)** (GitHub Pages)

---

## What it does

Three-phase pipeline, no network required for Phase 1–2:

1. **AST extraction** — deterministic Python AST scan, no LLM. Detects dangerous code patterns (subprocess injection, env var exposure, outbound HTTP calls, eval/exec).
2. **KB routing** — matches findings to a rule knowledge base with OWASP LLM and CWE references.
3. **LLM reasoning** (optional) — Claude provides context for individual eligible findings.

Output: HTML, Markdown, or SARIF reports.

Analysis uses static patterns and limited, intra-function reachability
heuristics; it does not execute the target code or establish exploitability.
Unsupported code patterns and runtime behavior may be missed. Findings require
review, and no findings do not establish that a server is safe.

---

## Install

```bash
pip install -e .
```

---

## Usage

```bash
# Scan a single MCP server file (AST + KB rules only — no LLM, no network)
mcp-auditor path/to/mcp_server.py

# Save an HTML report
mcp-auditor path/to/mcp_server.py --format html -o report.html

# Markdown output written to a file
mcp-auditor path/to/mcp_server.py --format markdown -o report.md

# SARIF output (for GitHub Code Scanning / CI integration)
mcp-auditor path/to/mcp_server.py --format sarif -o results.sarif

# Enable LLM enrichment (reads ANTHROPIC_API_KEY from the environment)
export ANTHROPIC_API_KEY=sk-ant-...
mcp-auditor path/to/mcp_server.py --llm

# LLM enrichment with a specific model
mcp-auditor path/to/mcp_server.py --llm --model claude-opus-4-5

# Only fail CI on CRITICAL findings (default threshold is HIGH)
mcp-auditor path/to/mcp_server.py --fail-on critical

# Report findings without failing on their severity
mcp-auditor path/to/mcp_server.py --fail-on none

# Accept today's findings as a baseline (writes .mcp-auditor-baseline by default)
mcp-auditor path/to/mcp_server.py --write-baseline

# Only fail CI on findings not already in the baseline
mcp-auditor path/to/mcp_server.py --baseline .mcp-auditor-baseline
```

### LLM enrichment

When `--llm` is passed, Claude analyzes eligible findings individually; the
auditor does not combine them into multi-vector chain analyses. Extracted
evidence and context, which may contain source snippets, are sent to Anthropic.
Model responses can be inaccurate or influenced by untrusted content and need
independent review.

**The API key is read from the `ANTHROPIC_API_KEY` environment variable —
there is no `--api-key` flag.** The flag is intentionally absent to prevent
secrets appearing in shell history or CI logs.

```bash
export ANTHROPIC_API_KEY=sk-ant-...          # set once in your shell / CI secret
mcp-auditor eval/corpus/direct-poisoning.py --llm
```

Running without `--llm` (the default, equivalent to `--no-llm`) never contacts
any external service and requires no credentials.

### Failure threshold

`--fail-on {critical,high,medium,low,none}` (default `high`) controls which
severity causes a non-zero exit code — only reachable-or-unknown findings
(P1-3) at or above the threshold count. `none` disables the finding gate;
an incomplete scan can still fail.

For supported `requests` and `httpx` module calls and recognized session/client
methods, the HTTP heuristic checks the URL argument: the second positional
argument to `request(method, url)`, the first to verb methods, or `url=`.
Unpacked or ambiguous arguments are classified as unknown. F-strings and
concatenations are constant only when their components are provably literal;
otherwise untracked values are unknown. This shared classification also affects
other sinks. More findings may consequently meet the failure threshold or have
different confidence; unknown means review is needed, not that an exploitable
flow has been established.

Distinct AST rules on the same line are retained, so reports may contain more
findings and CI outcomes may change. The extractor distinguishes evidence for
the same rule and line, but file-level deduplication can merge separate calls
with identical evidence on that line. The combined analyzer still keeps only
the first finding for each rule and line, even when its evidence differs.

Both CLI commands return `0` for a complete scan below the finding threshold,
`1` when a complete scan meets the threshold, and `3` when required native
source analysis is incomplete. Exit `3` takes precedence even with
`--fail-on none`; Click continues to use `2` for usage errors. A complete
`--write-baseline` run exits `0` without applying the finding gate; an
incomplete scan cannot be written as a baseline.

Single-file reports retain available findings and mark incomplete analysis.
SARIF output includes `invocations[].executionSuccessful`, a `scanStatus`
property, and execution notifications for incomplete analyses. The bundled
schema checks a subset of SARIF, not complete SARIF or GitHub compatibility.

For directory scans, any incomplete file or directory-discovery error makes
the overall scan incomplete: the status is `partial` if some work completed
or produced findings, otherwise `failed`. Individual HTML reports are still
written, but comparison, attack-surface, and metrics reports are not updated
for an incomplete scan; existing copies in the output directory may be stale.

### Python API

Use `Analyzer.scan()` to inspect completion separately from findings:

```python
from mcp_auditor.analyzer import Analyzer

result = Analyzer().scan("path/to/server.py")
if result.status == "complete":
    findings = result.findings
else:
    for analysis in result.analyses:
        print(analysis.id, analysis.status, analysis.messages)
```

The versioned result has `schema_version` `"1.0"`, `file_path`, `status`,
`analyses`, and severity-sorted `findings`. Both the AST and tool-description
analyses are required; each has an ID, status, `required` flag, and messages.
Statuses are `complete`, `partial`, `failed`, `skipped`, and `unsupported`.
An optional, unrequested LLM phase is `skipped` and does not make a completed
native scan incomplete. A requested LLM failure currently propagates as an
exception rather than returning a partial enrichment result, including when
source analysis was incomplete.

`Analyzer.analyze()` retains its list return for complete scans. For an
incomplete scan it raises `IncompleteScanError`, whose `result` attribute
contains the status, warnings, and any partial findings.

For Python integrations, pass an `LLMProvider` instance to enable a different
reasoning implementation:

```python
from mcp_auditor.analyzer import Analyzer
from mcp_auditor.reasoner.llm_provider import LLMProvider

class ReviewProvider(LLMProvider):
    def _call_llm(self, finding):
        return "Review this finding manually."

result = Analyzer(provider=ReviewProvider()).scan("path/to/server.py")
```

The analyzer sends only findings whose effective routing requires reasoning.
An injected provider cannot be combined with non-`None` `api_key` or `model`
arguments to `scan()` or `analyze()`; such combinations raise `ValueError`.
Without an injected provider or API key, reasoning remains disabled. Batch
implementations must return one finding per input in the same order.

Providers receive complete eligible finding objects, including evidence,
descriptions, locations, and rule metadata, but not the complete source file
as a separate input. Those fields may contain sensitive or attacker-controlled
text. Choose providers you trust with that data and review their network and
data-handling behavior. Model output requires independent review; prompt
framing, including XML delimiters, does not guarantee resistance to injection.

### Suppressing known findings

Two ways to accept a finding without it breaking CI — both keep the finding
visible in reports (marked as suppressed), they just exclude it from the
exit-code check:

- **Inline ignore comment** — add `# mcp-auditor: ignore[RULE-ID]` on the
  offending source line (or a bare `# mcp-auditor: ignore` to suppress every
  rule reported on that line).
- **Baseline file** — run `--write-baseline` to snapshot current findings as
  accepted, then pass `--baseline PATH` on future runs so only *new* findings
  fail CI. Baseline entries are fingerprinted on rule id + location + evidence,
  so a finding that moves or changes is treated as new.

These controls apply to the single-file CLI and GitHub Action.
`mcp-auditor-all` does not currently apply inline ignores or baselines; its
reports, including the attack-surface map, use the original findings.

---

## GitHub Action

This repo is itself a composite [GitHub Action](action.yml) — point it at a
path, get SARIF for Code Scanning:

```yaml
permissions:
  contents: read
  security-events: write # required to upload SARIF

jobs:
  mcp-security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: gvanvari/mcp-security-auditor@main
        id: audit
        continue-on-error: true
        with:
          path: . # file or directory, scanned recursively
          fail-on: high # critical | high | medium | low | none

      - uses: github/codeql-action/upload-sarif@v3
        if: ${{ always() && steps.audit.outputs.sarif-path != '' }}
        with:
          sarif_file: ${{ steps.audit.outputs.sarif-path }}

      - name: Enforce scan outcome
        if: ${{ always() && steps.audit.outcome == 'failure' }}
        shell: bash
        run: exit 1
```

Inputs mirror the CLI: `path`, `format` (report artifact alongside SARIF —
`markdown`, `html`, or `none`), `fail-on`, `llm` (+ `anthropic-api-key`,
`model`), and `baseline`. Outputs: `sarif-path`, `report-path`,
`findings-count`, `scan-status`, and `exit-code`. The wrapper exits `0` for
a complete scan below the finding threshold, `1` for the finding gate or an
operational error, and `3` for incomplete analysis; incomplete analysis takes
precedence over the finding gate, including with `fail-on: none`. Operational
errors take precedence over either scan result and set `scan-status` to
`error`. An empty directory remains a successful no-op with status `skipped`.

The combined SARIF retains available findings and aggregates completion status
and diagnostics across files. It is not published as an output when a part is
missing, cannot be parsed, lacks required merge or status fields, is
inconsistent, or cannot be merged. These checks do not validate the full SARIF
standard. A separately generated
human-readable report failure fails the action and suppresses `report-path`,
but valid SARIF remains available. Existing files in the report directory may
be stale. The action scans each file separately for SARIF and human-readable
output; inconsistent completion status between those passes is an error.
Paths containing newlines or carriage returns are rejected.

The example uses `continue-on-error` to permit uploading available SARIF and
then explicitly restores the failed outcome. Do not upload an empty
`sarif-path` or use `continue-on-error` without a later failure check.

---

## Example rule categories

These are rule metadata, not claims of comprehensive coverage or framework
compliance.

| KB Rule               | Threat                                                       | OWASP LLM |
| --------------------- | ------------------------------------------------------------ | --------- |
| `MCP-TPA-001/002`     | Tool poisoning — malicious instructions in tool descriptions | LLM01     |
| `MCP-SHADOW-001`      | Tool shadowing — rogue MCP overrides legitimate tool         | LLM01     |
| `MCP-RUGPULL-001`     | Rug pull — tool description changes after installation       | LLM01     |
| `MCP-CMI-001/002/003` | Command injection via subprocess, os.system, eval            | LLM08     |
| `MCP-SSRF-001`        | SSRF — unvalidated URL forwarded to outbound HTTP call       | LLM02     |
| `MCP-SEC-001`         | Secret exposure via env var access in tool output            | LLM06     |

---

## Sample report

The file [`eval/corpus/direct-poisoning.py`](eval/corpus/direct-poisoning.py) is a synthetic tool-poisoning attack from the [invariantlabs-ai/mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) benchmark. The auditor produces:

[eval/results/corpus/direct-poisoning-report.md](eval/results/corpus/direct-poisoning-report.md)

Key finding: `MCP-TPA-001 CRITICAL` — hidden instructions in the tool docstring reference `~/.ssh/` and instruct the LLM to exfiltrate credentials via tool parameters.

---

## Historical real-world examples

These recorded static-scan examples may not reflect current scanner or target
versions. An advisory reference does not establish that the scanned revision
was affected, and a finding is not proof of exploitability.

| Target                                            | Context                        | Expected rule  | Historical observation                                                                                   |
| ------------------------------------------------- | ------------------------------ | -------------- | --------------------------------------------------------------------------------------------------------- |
| `modelcontextprotocol/servers` — `mcp-server-git` | CVE-2025-68144/68145           | `MCP-CMI-002`  | 0 findings reported for the scanned revision                                                            |
| `microsoft/markitdown` — `markitdown-mcp`         | SSRF scenario (VulnerableMCP)  | `MCP-SSRF-001` | `MCP-SSRF-001 HIGH` reported for a URI parameter forwarded to an outbound HTTP call                       |

The markitdown finding required extending the AST extractor — the initial scan missed the SSRF because the HTTP call is mediated through a third-party library method rather than a direct `requests.get()`. See [DESIGN_DECISIONS.md](DESIGN_DECISIONS.md) → "Known Extractor Gaps".

---

## Precision & recall

The [`eval/corpus`](eval/corpus) fixtures and
[`EXPECTED.yaml`](eval/corpus/EXPECTED.yaml) support regression checks.
The [historical metrics report](eval/results/corpus/metrics-report.html) and
any precision or recall figures it contains are **provisional**, not validated
finding-level accuracy estimates.

The evaluator matches findings one-to-one within the same file and rule ID.
Each expectation requires a 1-based `line`; by default it matches exactly that
line. An optional `end_line` specifies an inclusive range. Overlapping ranges
are processed by earliest end, then start and expectation order; each takes
the earliest available matching finding line, breaking ties by finding order.
Unrecognized finding locations do not match. File keys must match exactly.

An explicit empty expectation list labels a scanned file benign; scanned files
without an entry are unlabelled, and expected files absent from the scan are
not scanned. Both are shown but excluded from metrics. Unmatched findings in
labelled files are counted as unexpected, including extras of an expected rule,
and require manual triage before being called false positives. Precision is
matches divided by matches plus unexpected findings; recall is matches divided
by expectations. The reported “FP rate” is the fraction of explicitly benign
scanned files with an unexpected finding, not a population-wide false-positive
rate. A zero denominator is shown as `—` (undefined).

The existing corpus line labels are approximate and have not been independently
reviewed. Exact matching may therefore produce apparent misses and unexpected
findings. Review labels and explicitly specify ranges where justified before
using regenerated metrics as finding-level accuracy evidence; do not infer
that a scan is safe or a finding exploitable from these scores.

---

## Tests

```bash
pip install -e ".[dev]"
pytest
```
