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

### Versioned JSON

The single-file CLI supports `--format json`; Python callers can serialize a
scan with `JSONReporter().generate(result, revision="known-source-revision")`.
The optional revision is supplied by the caller and is not independently
verified; the CLI leaves it null. The `source` object identifies the auditor
and its installed version, or null when the version is unavailable.

JSON schema version `1.0` includes scan status, per-analysis status and
messages, and findings with rule and source, severity, confidence,
reachability, location, remediation, CWE, suppression and a version-1 baseline
fingerprint. The native detector's pre-adjustment severity is not retained and
is therefore null; the current severity is `normalized`. A structured line is
null when the original location is approximate or cannot be reliably parsed;
the original location string remains available. Fingerprints use the existing
baseline algorithm and change when the rule, path, line or evidence changes.
Each finding's `owasp` is null when no OWASP identifier is available; otherwise
it contains `identifier`, `edition`, and `source`. When provenance is
unverified, `edition` and `source` are null. Like HTML and SARIF, JSON does not
include the entry points returned by the optional metadata analysis.

The JSON does not directly include the raw evidence field. Paths, descriptions
and model output can still contain sensitive information. Review reports before
sharing. Fields may be added within schema version `1.0`; consumers should
ignore fields they do not recognize. `JSONScanReport` provides a Pydantic
validation model for this version.

### Parsing external SARIF

The Python API can parse a pre-existing report without running its producer:

```python
from mcp_auditor.importers.sarif import parse_sarif

external = parse_sarif(sarif_text)
```

Python callers may instead use `import_sarif_file(path)` from the same module
to read one report, or combine a native `Analyzer.scan()` result and imported
results with `JSONReporter().generate_combined(native_result, [external])`.
Pass `None` for the native result to import without scanning source code.

The CLI can import alone or alongside a native scan:

```bash
mcp-auditor --import-sarif external.sarif --format json -o imported.json
mcp-auditor server.py --import-sarif external.sarif --format json -o combined.json
```

Import mode requires JSON output and cannot write a baseline. Its JSON wrapper
contains `schema_version`, overall `status`, an optional `native_scan` in the
native JSON format, and an `imports` array. Findings stay separated by source;
producer suppressions are not applied as local policy. Imported completion
remains unverified, so the CLI exits `3` even if the native scan completes and
the producer claims success. A failed native scan is retained in the wrapper.
Import mode does not execute external scanners or read referenced locations.

The parser accepts UTF-8 JSON up to 5 MiB,
SARIF version `2.1.0`, exactly one run and at most one invocation. A run must
identify its tool driver by name. Results must have `ruleId` and `message.text`;
their level, one physical location, and producer suppressions are optional.
Locations use a relative, non-traversing URI and optionally a positive
`region.startLine`. URI bases, artifact indexes, remote or absolute URIs,
multiple locations, non-text messages and index-only rule references are not
supported. Consequently, this profile does not accept every report produced by
the auditor's own SARIF exporter, which uses a URI base.

The parser rejects malformed JSON, duplicate keys, numeric tokens longer than
128 characters, non-finite numbers and unsupported structures
with `SARIFImportError`; it never opens or fetches a referenced URI. Producer
execution notifications are retained as text. Configuration notifications,
exception details, rule references by index, tool extensions, code flows,
stacks, related locations, fixes, and attachments are unsupported rather than
silently treated as analyzed. Producer suppressions are retained as context
but do not suppress findings locally.

The versioned `ImportedScan` result has status `unverified` even if the
producer claims success. Its original levels are preserved without guessing a
normalized severity. A valid document alone does not establish that the
external scan completed or covered the intended sources. Imported messages,
producer metadata and paths can contain sensitive information; review JSON
before sharing it.

#### Optional tool context

To associate imported locations with candidate local MCP tools, supply a
trusted source root explicitly:

```bash
mcp-auditor --import-sarif external.sarif --format json --mcp-context-root ./project
```

Python callers may use `attach_tool_context(external, root)` from
`mcp_auditor.importers.tool_context`. The returned report preserves the
original finding and adds context with basis `line-containment` and status
`matched`, `ambiguous`, `no-match`, or `unavailable`. Multiple overlapping
tool spans remain candidates rather than a single asserted match. Location
containment does not establish reachability, execution or exploitability.

Context is limited to Python files below the chosen root, at most 128 distinct
source URIs and 5 MiB per file. Symlinks are not followed, including symlinks
within the root. Missing locations, parsing or access failures, unsupported
platforms, and exceeded limits are recorded as unavailable. Where safe
descriptor-relative, no-follow access is unavailable, no source is read.
Tool association is not attempted unless requested and does not change
import completion status.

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

### Selecting native analyses

By default, both `ast` (generic sink detection) and `tool_descriptions`
(description rules) run. Python callers may explicitly select either or both:

```python
result = Analyzer().scan("path/to/server.py", components={"tool_descriptions"})
```

Omitted security analyses are recorded as required but skipped, so reduced
coverage is incomplete. Unknown components are reported as unsupported.
An empty selection does not constitute a completed scan.

The optional `metadata` component lists candidate decorated tools without
executing the source:

```python
result = Analyzer().scan("path/to/server.py", components={"metadata"})
for tool in result.entry_points:
    print(tool.name, tool.params, tool.lineno, tool.end_lineno)
```

Metadata-only results do not include security findings and have incomplete
security coverage. Decorator matching is heuristic: it does not establish
runtime registration or execution. Parse and source access failures are reported
in the metadata analysis status. Metadata extraction can also be selected
alongside the two security analyses. `Analyzer.analyze()` accepts the same
selection but raises `IncompleteScanError` for incomplete coverage.

The CLI continues to run both security analyses. This is not a general-purpose
scanner or reporter plugin framework.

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
standard. Each file is scanned once; that scan produces both SARIF and the
requested human-readable report. A human-readable report failure fails the
action and suppresses `report-path`, but valid SARIF remains available.
Existing files in the report directory may be stale. Paths containing newlines
or carriage returns are rejected.

The example uses `continue-on-error` to permit uploading available SARIF and
then explicitly restores the failed outcome. Do not upload an empty
`sarif-path` or use `continue-on-error` without a later failure check.
