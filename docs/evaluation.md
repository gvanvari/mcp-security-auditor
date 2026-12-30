# Evaluation and examples

[Back to overview](../README.md) · [Usage](usage.md) · [Integrations](integrations.md)

## Precision and recall

The [`eval/corpus`](../eval/corpus) fixtures and
[`EXPECTED.yaml`](../eval/corpus/EXPECTED.yaml) support regression checks.
The [historical metrics report](../eval/results/corpus/metrics-report.html)
and any precision or recall figures it contains are **provisional**, not
validated finding-level accuracy estimates.

The evaluator matches findings one-to-one within the same file and rule ID.
Each expectation requires a 1-based `line`; by default it matches exactly that
line. An optional `end_line` specifies an inclusive range. Overlapping ranges
are processed by earliest end, then start and expectation order; each takes
the earliest available matching finding line, breaking ties by finding order.
Unrecognized finding locations do not match. File keys must match exactly.

An explicit empty expectation list labels a scanned file benign; scanned files
without an entry are unlabelled, and expected files absent from the scan are
not scanned. Both are shown but excluded from metrics. Unmatched findings in
labelled files are counted as unexpected, including extras of an expected
rule, and require manual triage before being called false positives. Precision
is matches divided by matches plus unexpected findings; recall is matches
divided by expectations. The reported “FP rate” is the fraction of explicitly
benign scanned files with an unexpected finding, not a population-wide
false-positive rate. A zero denominator is shown as `—` (undefined).

The existing corpus line labels are approximate and have not been independently
reviewed. Exact matching may therefore produce apparent misses and unexpected
findings. Review labels and explicitly specify ranges where justified before
using regenerated metrics as finding-level accuracy evidence; do not infer
that a scan is safe or a finding exploitable from these scores.

## Sample report

[`eval/corpus/direct-poisoning.py`](../eval/corpus/direct-poisoning.py) is a
synthetic tool-poisoning example from the
[invariantlabs-ai/mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments)
benchmark. A [historical Markdown report](../eval/results/corpus/direct-poisoning-report.md)
shows an earlier report format; its finding counts may not reflect the current
scanner. Generate a fresh report using the [usage guide](usage.md).

## Historical real-world examples

These recorded static-scan examples may not reflect current scanner or target
versions. An advisory reference does not establish that the scanned revision
was affected, and a finding is not proof of exploitability.

| Target | Context | Expected rule | Historical observation |
|---|---|---|---|
| `modelcontextprotocol/servers` — `mcp-server-git` | CVE-2025-68144/68145 | `MCP-CMI-002` | 0 findings reported for the scanned revision. |
| `microsoft/markitdown` — `markitdown-mcp` | SSRF scenario (VulnerableMCP) | `MCP-SSRF-001` | `MCP-SSRF-001 HIGH` reported for a URI parameter forwarded to an outbound HTTP call. |

The markitdown finding required extending the AST extractor; see
[DESIGN_DECISIONS.md](../DESIGN_DECISIONS.md) for historical extractor gaps.

## Tests

From the repository root:

```bash
pip install -e ".[dev]"
pytest
```
