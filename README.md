# 🛡️ MCP Security Auditor

### Your AI sees tools. See the risks.

MCP Security Auditor scans Python MCP servers for suspicious tool descriptions
and code patterns—then gives you the context to investigate them.

[![CI](https://github.com/gvanvari/mcp-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/gvanvari/mcp-security-auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

`Python 3.10+` &nbsp; `Offline by default` &nbsp; `LLM optional` &nbsp; `CI-ready`

**[🚀 Try it now](#quick-start)** &nbsp; · &nbsp; [Explore the findings](#what-it-looks-for) &nbsp; · &nbsp; [See what you can customize](#what-you-can-customize)

---

## Your MCP server, in a different light

An MCP server can expose useful capabilities to an AI application—but its
tool descriptions and the code behind them also deserve a closer look.
This project helps you find **signals worth reviewing before you ship**.

| 🔍 **Look at both sides** | 🧭 **Get useful context** |
|---|---|
| Inspect AI-facing tool descriptions **and** Python source patterns in the same scan. | See the rule, location, description, and remediation guidance alongside a finding. |
| 🏠 **Start locally** | 🚦 **Bring it into CI** |
| Scan without an LLM, API key, or network connection by default. | Generate reports, export SARIF, and choose when findings should fail your workflow. |

## From source to signal

| ① **Source** | ② **Inspect** | ③ **Add context** | ④ **Review** |
|:---|:---|:---|:---|
| Python MCP server | Tool descriptions + code patterns | Rule guidance + optional LLM commentary | Markdown, HTML, SARIF, or CI outcome |

The default inspection and rule lookup run locally. LLM commentary is
**optional** and applies to eligible findings; when enabled, it may send
finding data to the chosen provider.

## What it looks for

| | Area | Examples of signals |
|---|---|---|
| 💬 | **Tool descriptions** | Credential-path references, hidden-instruction markers, cross-tool references, and a narrow description-mutation pattern. |
| ⚙️ | **Commands and execution** | Supported patterns involving shell commands, subprocesses, `eval`, or `exec`. |
| 🌐 | **Outbound requests** | Supported HTTP calls and URL-forwarding patterns that may need SSRF review. |
| 🔑 | **Sensitive operations** | Environment-variable access and supported unsafe-deserialization patterns. |

> **A signal is a starting point, not a verdict.** Findings need review; the
> auditor does not prove that a pattern is exploitable or that a server is safe.

## What a finding looks like

The included synthetic example produces a finding like this:

> 🔴 **CRITICAL · Credential file path in tool description**<br>
> **Rule:** `MCP-TPA-001`<br>
> **Location:** `function:add, docstring (line ~10)`<br>
> **Evidence:** credential-path references in the tool description<br>
> **Next step:** review the description and the report's remediation guidance

This is a shortened illustration. Generate a fresh report to see the finding
details and guidance. A [historical sample report](eval/results/corpus/direct-poisoning-report.md)
shows an earlier format and may have outdated counts.

## Quick start

**1 · Install** — clone the repository and install with Python 3.10+:

```bash
git clone https://github.com/gvanvari/mcp-security-auditor.git
cd mcp-security-auditor
pip install -e .
```

**2 · Scan** — run the included synthetic example offline:

```bash
mcp-auditor eval/corpus/direct-poisoning.py --format html -o report.html
```

**3 · Explore** — open `report.html` and review the findings. The example
exits with code `1` because its findings meet the default severity threshold;
the report is still written.

Replace the example path with your own Python file, or scan a directory with
`mcp-auditor-all`. **[See all usage and output options →](docs/usage.md)**

## What you can customize

Use the pieces that fit your workflow:

| | Component | Available today |
|---|---|---|
| 🧠 | **Reasoning provider** | Off by default. Use Claude with `--llm`, or [inject your own provider](docs/integrations.md#reasoning-providers) through Python. |
| 📚 | **Rule context** | Load an alternative YAML knowledge base through the [Python API](docs/integrations.md#knowledge-base). Detection logic remains built in. |
| 📄 | **Report format** | Choose Markdown, HTML, or SARIF for a single-file scan. Directory scans also produce aggregate reports. |
| 🎚️ | **CI policy** | Set a severity threshold or disable the finding gate with `--fail-on`. Incomplete native analysis can still fail. |
| 🏷️ | **Accepted findings** | Use an inline ignore or baseline to keep known findings visible without failing the single-file CLI and Action gate. |

The native code and description analyzers are **not currently swappable** via
configuration, and output selection is not a general reporter plugin system.
[See the integration guide](docs/integrations.md) for the exact boundaries.

## GitHub Action

Run the included [GitHub Action](action.yml) in your workflow to scan a file
or directory and generate combined SARIF. Uploading SARIF to GitHub Code
Scanning is a separate step.

**[⚡ See the complete workflow and action outputs →](docs/integrations.md#github-action)**

## Suppressing known findings

Inline ignores and baselines preserve findings in the report while excluding
them from the single-file CLI and Action finding gate. They are not currently
applied by `mcp-auditor-all`.

**[Learn how to use suppressions →](docs/usage.md#suppressing-known-findings)**

## Precision & recall

The evaluation corpus compares findings one-to-one by file, rule, and
location. Its labels and historical metrics remain **provisional** and require
independent review; unmatched findings are not automatically false positives.
[Read the matching rules and evaluation limits](docs/evaluation.md#precision-and-recall).

## Limitations

The auditor reads source without executing the target. It uses static patterns
and limited, intra-function reachability heuristics, not comprehensive
runtime or cross-file analysis. It can miss issues or report benign patterns.
Findings require review, and no findings do **not** establish that a server is
safe. Optional model output may be inaccurate or influenced by untrusted text.

## Documentation

- [Usage, reports, exit codes, and suppressions](docs/usage.md)
- [Python API, customization, and GitHub Action](docs/integrations.md)
- [Evaluation, examples, and tests](docs/evaluation.md)
- [Design-era architecture visualization](https://gvanvari.github.io/mcp-security-auditor/) — some planned capabilities may not reflect the current implementation.
