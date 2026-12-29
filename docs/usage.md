# Usage and scan behavior

[Back to overview](../README.md) · [Python API and GitHub Action](integrations.md) · [Evaluation](evaluation.md)

## Install

Requires Python 3.10 or later. From a clone of this repository:

```bash
pip install -e .
```

## Scan and report

```bash
# Default: Markdown output, no LLM
mcp-auditor path/to/mcp_server.py

# Save a human-readable report
mcp-auditor path/to/mcp_server.py --format html -o report.html
mcp-auditor path/to/mcp_server.py --format markdown -o report.md

# Save SARIF for an integration
mcp-auditor path/to/mcp_server.py --format sarif -o results.sarif

# Recursively scan a directory and produce individual and aggregate reports
mcp-auditor-all path/to/project --output-dir audit-reports
```

Directory scans exclude directories such as `.venv`, `node_modules`, and
`tests`. See `mcp-auditor-all --help` for the supported options and
exclusions. Analysis is within individual files; cross-file data flow is not
tracked.

## Rule categories

These are supported pattern categories, not claims of comprehensive coverage
or framework compliance. See the [knowledge base](../mcp_auditor/kb/) for
rule metadata and references.

| Rule IDs | Examples of signals |
|---|---|
| `MCP-TPA-001/002` | Credential-path references and instruction markers in tool descriptions. |
| `MCP-SHADOW-001` | Structural or weaker indicators of cross-tool references in descriptions. |
| `MCP-RUGPULL-001` | A narrow conditional tool-description mutation pattern. |
| `MCP-CMI-001/002/003` | Supported shell, subprocess, `eval`, and `exec` patterns. |
| `MCP-SSRF-001` | Supported HTTP calls and URL-forwarding patterns. |
| `MCP-SEC-001` | Environment-variable access; it does not prove a secret was exposed. |
| `MCP-DESER-001/002` | Supported `pickle` and YAML deserialization patterns. |

For YAML, recognized PyYAML `SafeLoader` and `CSafeLoader` imports are
accepted in positional or keyword form. Other or unresolved loaders remain
findings for review. An omitted loader does not prove unsafe behavior: it
depends on the target's PyYAML version, and some versions require a loader.
Import resolution is static and conservative, not a proof of runtime bindings.

YAML finding evidence has changed to avoid claiming that an unknown loader is
unsafe. Because baseline fingerprints include evidence, previously accepted
YAML findings may reappear. Review them and update the baseline as needed;
finding counts and CI outcomes can change.

## Optional LLM enrichment

By default, the auditor does not contact an external service or require
credentials. Use `--llm` to send eligible findings individually to Claude:

```bash
export ANTHROPIC_API_KEY=your-key
mcp-auditor path/to/mcp_server.py --llm
mcp-auditor path/to/mcp_server.py --llm --model claude-opus-4-5
```

The key is read from the environment; there is no `--api-key` flag. Extracted
evidence and context, which may contain source snippets, are sent to Anthropic.
Review the data you are scanning and your provider's data-handling practices.
Model responses can be inaccurate or influenced by untrusted content, and
require independent review. The default provider does not combine findings
into multi-vector chain analyses.

Python callers can inject another provider; see the
[provider interface](integrations.md#reasoning-providers).
When requested enrichment has an expected operational failure, the scan
retains available findings and reports incomplete status; completed sequential
enrichments are retained. Scan diagnostics omit raw provider error text,
which may contain sensitive data.
Without `--llm`, enrichment is skipped and does not make the scan incomplete.

## Failure threshold and exit codes

`--fail-on {critical,high,medium,low,none}` sets the minimum severity that
fails the finding gate; the default is `high`. The gate considers
unsuppressed findings classified as `reachable` or `unknown`. A `constant`
finding remains in the report but does not fail this gate. These
classifications are limited heuristics, not proof of safety or exploitability.

```bash
mcp-auditor path/to/mcp_server.py --fail-on critical
mcp-auditor path/to/mcp_server.py --fail-on none
```

Both CLI commands return:

| Code | Meaning |
|---|---|
| `0` | A complete scan below the finding threshold. A complete `--write-baseline` also exits `0` without applying the finding gate. |
| `1` | A complete scan with a finding at or above the threshold. Other operational failures may also exit nonzero. |
| `2` | Command-line usage error from Click. |
| `3` | Required source analysis or requested LLM enrichment is incomplete, taking precedence over the finding gate, even with `--fail-on none`. |

An incomplete scan cannot be written as a baseline. Single-file reports
retain available findings and mark incomplete analysis. SARIF includes
`invocations[].executionSuccessful`, a `scanStatus` property, and execution
notifications. The bundled schema checks a subset of SARIF, not complete
SARIF or GitHub compatibility.

For directory scans, any incomplete file or directory-discovery error makes
the overall scan incomplete: the status is `partial` if some work completed
or produced findings, otherwise `failed`. Individual HTML reports are still
written, but comparison, attack-surface, and metrics reports are not updated
for an incomplete scan; existing copies in the output directory may be stale.

### Detection and deduplication details

For supported `requests` and `httpx` module calls and recognized session/client
methods, the HTTP heuristic checks the URL argument: the second positional
argument to `request(method, url)`, the first to verb methods, or `url=`.
Unpacked or ambiguous arguments are classified as unknown. F-strings and
concatenations are constant only when their components are provably literal;
otherwise untracked values are unknown. This shared classification also affects
other sinks. Unknown means review is needed, not that an exploitable flow has
been established.

Distinct AST rules on the same line are retained. The extractor distinguishes
evidence for the same rule and line, but file-level deduplication can merge
separate calls with identical evidence on that line. The combined analyzer
keeps only the first finding for each rule and line, even when evidence differs.

## Suppressing known findings

Suppressions mark findings rather than removing them from reports; suppressed
findings do not fail the severity gate. These controls apply to the single-file
CLI, directory CLI, and GitHub Action:

- **Inline ignore:** add `# mcp-auditor: ignore[RULE-ID]` to the offending
  source line. A bare `# mcp-auditor: ignore` suppresses every rule on that line.
- **Baseline:** snapshot findings as accepted, then use the baseline on
  subsequent runs:

  ```bash
  mcp-auditor path/to/mcp_server.py --write-baseline
  mcp-auditor path/to/mcp_server.py --baseline .mcp-auditor-baseline
  mcp-auditor-all path/to --baseline .mcp-auditor-baseline
  ```

Baseline entries use rule ID, exact file path spelling, location, and evidence,
so a finding that moves or changes is treated as new. Use the same path spelling
when creating and applying a baseline: relative and absolute paths are not
automatically treated as equivalent. Directory scans preserve the directory
path spelling supplied by the caller when constructing file paths. Suppression
is acceptance of a finding, not a fix.
