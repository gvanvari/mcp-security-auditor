# Integrations and customization

[Back to overview](../README.md) · [Usage and scan behavior](usage.md) · [Evaluation](evaluation.md)

## Python API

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
`analyses`, and severity-sorted `findings`. Both AST and tool-description
analyses are required; each has an ID, status, `required` flag, and messages.
Statuses are `complete`, `partial`, `failed`, `skipped`, and `unsupported`.
An optional, unrequested LLM phase is `skipped` and does not make a completed
native scan incomplete. When requested enrichment has an expected operational
failure, native findings and any completed sequential enrichments remain
available. Its analysis status is `partial` if some enrichment completed,
otherwise `failed`; the overall scan remains incomplete. Diagnostics identify
the failure category without including the provider's error text.

`Analyzer.analyze()` retains its list return for complete scans. For an
incomplete scan it raises `IncompleteScanError`, whose `result` attribute
contains the status, warnings, and any partial findings.

### Reasoning providers

Pass an `LLMProvider` instance to enable a different reasoning implementation:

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
implementations must return one finding per input in the same order. Provider
injection is a Python API feature, not a CLI provider-selection option.

Providers should raise `LLMProviderError` for expected operational failures,
`LLMConfigurationError` for credential or configuration failures, or
`TimeoutError` for timeouts. The default sequential batch preserves completed
results when one of these failures occurs. Custom batch overrides can raise
`LLMBatchError` with their completed prefix and the failure to preserve partial
enrichment, or raise an expected failure directly if no partial results are
available. Other exceptions and invalid batch sizes still propagate. Passing an
empty `api_key` requests the default provider rather than disabling reasoning;
if no environment key is available, the scan reports an incomplete result.
Direct callers of the default `analyze_batch()` receive `LLMBatchError` on
these expected failures instead of the original exception.

Providers receive complete eligible finding objects, including evidence,
descriptions, locations, and rule metadata, but not the complete source file
as a separate input. Those fields may contain sensitive or attacker-controlled
text. Choose providers you trust with that data and review their network and
data-handling behavior. Model output requires independent review; prompt
framing, including XML delimiters, does not guarantee resistance to injection.

### Knowledge base

Python callers can pass `Analyzer(kb_dir="path/to/rules")` to load rule
metadata from another directory of validated YAML rule files. This changes
the explanations, remediation, references, and routing associated with rule
IDs; it does **not** replace the built-in Python detection logic. Findings
without a matching rule receive fallback metadata.

#### Framework references

Framework references provide context, not proof of a vulnerability or
compliance. The `MCP-TPA-002` prompt-injection reference is identified as
[OWASP LLM01, 2023–24](https://genai.owasp.org/llmrisk2023-24/llm01-24-prompt-injection/).
Other existing OWASP references retain their identifiers but have unverified
editions; a mismatch between extractor and rule identifiers also remains
unverified. OWASP identifiers can mean different things in the
[2025 edition](https://genai.owasp.org/llm-top-10/).

Custom rules may supply both `owasp_edition` and `owasp_source`; provide neither
when the provenance is unknown. CWE identifiers refer to weakness categories,
not ATT&CK or ATLAS techniques. For example, shell command injection and
unvalidated outbound requests can relate to
[CWE-78](https://cwe.mitre.org/data/definitions/78.html) and
[CWE-918](https://cwe.mitre.org/data/definitions/918.html), respectively;
the scanner's pattern alone does not establish either weakness. Other rule
associations have not been independently reviewed. SARIF includes
[MITRE CWE](https://cwe.mitre.org/) references when available, but does not
claim a CWE catalog version because the current mappings do not record one.

The native AST and tool-description analyzers are currently constructed by
`Analyzer`; they are not separately selectable or injectable through this API.
Report formats and failure thresholds are selectable, but this is not a
general-purpose scanner or reporter plugin framework.

## GitHub Action

The repository is a composite [GitHub Action](../action.yml). This example
scans a checkout, uploads available SARIF, then enforces the action's outcome:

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

Inputs mirror the CLI: `path`, `format` (report artifact alongside SARIF:
`markdown`, `html`, or `none`), `fail-on`, `llm` (+ `anthropic-api-key`,
`model`), and `baseline`. Outputs: `sarif-path`, `report-path`,
`findings-count`, `scan-status`, and `exit-code`. The action produces SARIF;
uploading it to GitHub Code Scanning requires a separate step, as above.

The wrapper exits `0` for a complete scan below the finding threshold, `1`
for the finding gate or an operational error, and `3` for incomplete analysis;
incomplete analysis takes precedence over the finding gate, including with
`fail-on: none`. Operational errors take precedence over either scan result
and set `scan-status` to `error`. An empty directory remains a successful
no-op with status `skipped`.

The combined SARIF retains available findings and aggregates completion status
and diagnostics across files. It is not published as an output when a part is
missing, cannot be parsed, lacks required merge or status fields, is
inconsistent, or cannot be merged. These checks do not validate the full SARIF
standard. A separately generated human-readable report failure fails the
action and suppresses `report-path`, but valid SARIF remains available.
Existing files in the report directory may be stale. The action scans each
file separately for SARIF and human-readable output; inconsistent completion
status between those passes is an error. Paths containing newlines or
carriage returns are rejected.

The example uses `continue-on-error` to permit uploading available SARIF and
then explicitly restores the failed outcome. Do not upload an empty
`sarif-path` or use `continue-on-error` without a later failure check.
