"""
Tests for P2-4 — scripts/run-scan.sh, the script action.yml's composite
"Run scan" step invokes.

Runs the real script via subprocess against temp fixture files so these
tests catch shell portability bugs (e.g. bash-3.2-incompatible constructs —
GitHub runners ship a modern bash, but this repo's dev machines may not)
that a pure-Python reimplementation would hide.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import jsonschema
import pytest
import yaml

SCRIPT = Path(__file__).parent.parent / "scripts" / "run-scan.sh"
SCHEMA = json.loads(
    (Path(__file__).parent / "schemas" / "sarif-2.1.0.schema.json").read_text(encoding="utf-8")
)

_CLEAN_SOURCE = """\
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("clean")

@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b
"""

_VULNERABLE_SOURCE = """\
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("vuln")

@mcp.tool()
def run(cmd: str) -> str:
    subprocess.run(cmd, shell=True)
    return ""
"""


def test_action_exposes_wrapper_status_outputs():
    action = yaml.safe_load((SCRIPT.parent.parent / "action.yml").read_text(encoding="utf-8"))
    for name in ("scan-status", "exit-code"):
        assert action["outputs"][name]["value"] == f"${{{{ steps.scan.outputs.{name} }}}}"


def _run_script(cwd: Path, env_overrides: dict) -> tuple[int, dict, str]:
    """Run run-scan.sh with GITHUB_OUTPUT captured to a temp file; return
    (exit_code, parsed key=value output pairs, combined stdout+stderr)."""
    github_output = cwd / "github_output.txt"
    github_output.write_text("", encoding="utf-8")

    env = os.environ.copy()
    env["GITHUB_OUTPUT"] = str(github_output)
    env.update({
        "INPUT_PATH": ".",
        "INPUT_FORMAT": "markdown",
        "INPUT_FAIL_ON": "high",
        "INPUT_LLM": "false",
        "INPUT_MODEL": "claude-haiku-4-5",
        "INPUT_BASELINE": "",
    })
    env.update(env_overrides)

    proc = subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )

    outputs = {}
    for line in github_output.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            outputs[key] = value

    return proc.returncode, outputs, proc.stdout + proc.stderr


class TestRunScanScript:
    @pytest.mark.parametrize("output_format, extension", [("markdown", "md"), ("html", "html")])
    def test_human_and_sarif_reports_scan_each_file_once(self, tmp_path, output_format, extension):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "a.py").write_text(_CLEAN_SOURCE, encoding="utf-8")
        (pkg / "b.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        calls = tmp_path / "calls.txt"
        real_scanner = shutil.which("mcp-auditor")
        assert real_scanner is not None
        scanner = bin_dir / "mcp-auditor"
        scanner.write_text(
            "#!/bin/bash\n"
            f"echo scan >> {shlex.quote(str(calls))}\n"
            f"exec {shlex.quote(real_scanner)} \"$@\"\n",
            encoding="utf-8",
        )
        scanner.chmod(0o755)
        rc, outputs, log = _run_script(
            tmp_path, {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(pkg), "INPUT_FORMAT": output_format, "INPUT_FAIL_ON": "none",
            }
        )
        assert rc == 0, log
        assert calls.read_text(encoding="utf-8").splitlines() == ["scan", "scan"]
        assert outputs["sarif-path"] and outputs["report-path"]
        assert len(list(Path(outputs["report-path"]).glob(f"*.{extension}"))) == 2

    def test_missing_llm_key_retains_findings_and_incomplete_status(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
                "INPUT_LLM": "true",
                "ANTHROPIC_API_KEY": "",
            },
        )

        assert rc == 3, log
        assert outputs["scan-status"] == "partial"
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        assert sarif["runs"][0]["results"]
        assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
        assert "credentials" in log.lower()

    def test_incomplete_scan_fails_even_when_finding_gate_is_disabled(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text("def broken(:\n", encoding="utf-8")

        rc, _, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc != 0, log
        assert "No findings detected" not in log

    @pytest.mark.parametrize("output_format", ["none", "markdown"])
    def test_incomplete_file_preserves_status_and_diagnostics(self, tmp_path, output_format):
        server = tmp_path / "invalid.py"
        server.write_text("def broken(:\n", encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path, {"INPUT_PATH": str(server), "INPUT_FORMAT": output_format, "INPUT_FAIL_ON": "none"}
        )

        assert rc == 3, log
        assert "incomplete" in log.lower()
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        jsonschema.validate(sarif, SCHEMA)
        invocation = sarif["runs"][0]["invocations"][0]
        assert invocation["executionSuccessful"] is False
        assert invocation["properties"]["scanStatus"] == "failed"
        assert any("SyntaxError" in n["message"]["text"]
                   for n in invocation["toolExecutionNotifications"])
        assert outputs["scan-status"] == "failed"
        assert outputs["exit-code"] == "3"
        if output_format == "markdown":
            report = next(Path(outputs["report-path"]).glob("*.md")).read_text(encoding="utf-8")
            assert "failed" in report.lower()
            assert "No findings detected" not in report

    @pytest.mark.parametrize("fail_on", ["none", "high"])
    def test_mixed_scan_aggregates_incomplete_status_and_findings(self, tmp_path, fail_on):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        marker = tmp_path / "executed"
        (pkg / "a_clean.py").write_text(
            f"open({str(marker)!r}, 'w').write('executed')\n" + _CLEAN_SOURCE,
            encoding="utf-8",
        )
        (pkg / "b_invalid.py").write_text("def broken(:\n", encoding="utf-8")
        (pkg / "c_invalid.py").write_text("def also_broken(:\n", encoding="utf-8")
        (pkg / "d_vulnerable.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path, {"INPUT_PATH": str(pkg), "INPUT_FORMAT": "none", "INPUT_FAIL_ON": fail_on}
        )

        assert not marker.exists()
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        jsonschema.validate(sarif, SCHEMA)
        run = sarif["runs"][0]
        assert run["results"]
        invocation = run["invocations"][0]
        assert invocation["executionSuccessful"] is False
        assert invocation["properties"]["scanStatus"] == "partial"
        messages = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
        assert sum("SyntaxError" in message for message in messages) >= 2
        assert rc == 3, log
        assert outputs["scan-status"] == "partial"
        assert outputs["exit-code"] == "3"
        assert "incomplete" in log.lower()

    @pytest.mark.parametrize(
        "part",
        ["missing", "malformed", "missing-status", "wrong-results", "missing-notifications", "wrong-taxonomies"],
    )
    def test_missing_or_malformed_sarif_part_fails_without_advertising_artifact(
        self, tmp_path, part
    ):
        server = tmp_path / "server.py"
        server.write_text(_CLEAN_SOURCE, encoding="utf-8")
        stale_sarif = tmp_path / "mcp-auditor-results.sarif"
        stale_sarif.write_text("stale SARIF", encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        scanner = bin_dir / "mcp-auditor"
        doc = {
            "$schema": "https://example.com/schema.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "fake", "rules": []}},
                "results": [],
                "invocations": [{
                    "executionSuccessful": part != "missing-notifications",
                    "properties": {"scanStatus": "failed" if part == "missing-notifications" else "complete"},
                }],
            }],
        }
        if part == "missing-status":
            del doc["runs"][0]["invocations"]
        elif part == "wrong-results":
            doc["runs"][0]["results"] = {}
        elif part == "wrong-taxonomies":
            doc["runs"][0]["taxonomies"] = {}
        content = "not json" if part == "malformed" else json.dumps(doc)
        write_part = "" if part == "missing" else f"    printf '%s' {shlex.quote(content)} > \"$1\"\n"
        scanner.write_text(
            "#!/bin/bash\n"
            "while [[ $# -gt 0 ]]; do\n"
            "  if [[ \"$1\" == '-o' ]]; then\n"
            "    shift\n"
            + write_part + "    break\n"
            "  fi\n"
            "  shift\n"
            "done\n"
            + ("exit 3\n" if part == "missing-notifications" else "exit 0\n"),
            encoding="utf-8",
        )
        scanner.chmod(0o755)

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc != 0, log
        assert not outputs.get("sarif-path")
        assert not outputs.get("findings-count")
        assert outputs["scan-status"] == "error"
        assert outputs["exit-code"] == "1"
        assert "error" in log.lower()
        assert stale_sarif.read_text(encoding="utf-8") == "stale SARIF"

    @pytest.mark.parametrize("report_result", ["nonzero", "missing"])
    @pytest.mark.parametrize("source_status", ["complete", "incomplete"])
    def test_human_report_failure_is_not_suppressed(self, tmp_path, report_result, source_status):
        server = tmp_path / "server.py"
        server.write_text(
            _CLEAN_SOURCE if source_status == "complete" else "def broken(:\n",
            encoding="utf-8",
        )
        if report_result == "missing":
            report_dir = tmp_path / "mcp-auditor-reports"
            report_dir.mkdir()
            (report_dir / f"{str(server).replace('/', '_')}.md").write_text(
                "stale report", encoding="utf-8"
            )
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        scanner = bin_dir / "mcp-auditor"
        real_scanner = shutil.which("mcp-auditor")
        assert real_scanner is not None
        scanner.write_text(
            "#!/bin/bash\n"
            f"{shlex.quote(real_scanner)} \"$@\"\n"
            "rc=$?\n"
            "rm -f -- \"$5\"\n"
            + (
                "echo 'report generation failed' >&2\n"
                "if [[ $rc -eq 3 ]]; then exit 5; else exit 4; fi\n"
                if report_result == "nonzero" else "exit \"$rc\"\n"
            ),
            encoding="utf-8",
        )
        scanner.chmod(0o755)

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc != 0, log
        assert "error" in log.lower()
        assert not outputs.get("report-path")
        assert outputs["scan-status"] == "error"
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is (
            source_status == "complete"
        )

    def test_directory_discovery_error_does_not_report_success(self, tmp_path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "server.py").write_text(_CLEAN_SOURCE, encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        finder = bin_dir / "find"
        finder.write_text("#!/bin/bash\necho 'discovery failed' >&2\nexit 1\n", encoding="utf-8")
        finder.chmod(0o755)

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(pkg),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc != 0, log
        assert "discovery failed" in log
        assert not outputs.get("sarif-path")
        assert not outputs.get("findings-count")
        assert outputs["scan-status"] == "error"

    @pytest.mark.parametrize("line_break", ["\n", "\r"])
    @pytest.mark.parametrize("source_kind", ["directory", "file"])
    def test_newline_in_filename_cannot_hide_a_file(self, tmp_path, line_break, source_kind):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        source = pkg / f"a{line_break}b.py"
        source.write_text("def broken(:\n", encoding="utf-8")
        (pkg / "a").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(pkg if source_kind == "directory" else source),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc != 0, log
        assert outputs["scan-status"] == "error"
        assert not outputs["sarif-path"]
        assert "newline" in log.lower()

    def test_all_failed_files_are_reported_as_failed(self, tmp_path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "a.py").write_text("def broken(:\n", encoding="utf-8")
        (pkg / "b.py").write_text("def broken_again(:\n", encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path, {"INPUT_PATH": str(pkg), "INPUT_FORMAT": "none", "INPUT_FAIL_ON": "none"}
        )

        assert rc == 3, log
        assert outputs["scan-status"] == "failed"
        invocation = json.loads(Path(outputs["sarif-path"]).read_text())["runs"][0]["invocations"][0]
        assert invocation["properties"]["scanStatus"] == "failed"
        assert invocation["executionSuccessful"] is False
        messages = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
        assert any("a.py" in message for message in messages)
        assert any("b.py" in message for message in messages)

    def test_combined_scan_status_must_match_sarif(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_CLEAN_SOURCE, encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_scanner = shutil.which("mcp-auditor")
        assert real_scanner is not None
        scanner = bin_dir / "mcp-auditor"
        scanner.write_text(
            "#!/bin/bash\n"
            f"{shlex.quote(real_scanner)} \"$@\"\n"
            "exit 3\n",
            encoding="utf-8",
        )
        scanner.chmod(0o755)

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc == 1, log
        assert outputs["scan-status"] == "error"
        assert not outputs["sarif-path"]
        assert "disagrees" in log.lower()

    def test_merge_write_failure_does_not_advertise_sarif(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_CLEAN_SOURCE, encoding="utf-8")
        (tmp_path / "mcp-auditor-results.sarif").mkdir()

        rc, outputs, log = _run_script(
            tmp_path, {"INPUT_PATH": str(server), "INPUT_FORMAT": "none", "INPUT_FAIL_ON": "none"}
        )

        assert rc == 1, log
        assert outputs["scan-status"] == "error"
        assert not outputs["sarif-path"]
        assert not outputs["findings-count"]
        assert "merge failed" in log.lower()

    def test_sarif_status_must_match_scanner_exit(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text("def broken(:\n", encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_scanner = shutil.which("mcp-auditor")
        assert real_scanner is not None
        scanner = bin_dir / "mcp-auditor"
        scanner.write_text(
            "#!/bin/bash\n"
            f"{shlex.quote(real_scanner)} \"$@\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        scanner.chmod(0o755)

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
            },
        )

        assert rc == 1, log
        assert outputs["scan-status"] == "error"
        assert not outputs["sarif-path"]
        assert "disagrees" in log

    def test_single_clean_file_exits_0(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_CLEAN_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "high",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        assert outputs["findings-count"] == "0"
        assert outputs["scan-status"] == "complete"
        assert outputs["exit-code"] == "0"
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        jsonschema.validate(sarif, SCHEMA)

    def test_single_vulnerable_file_exits_1_by_default(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "high",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 1, log
        assert int(outputs["findings-count"]) >= 1
        assert outputs["scan-status"] == "complete"
        assert outputs["exit-code"] == "1"

    def test_fail_on_none_always_exits_0(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        assert int(outputs["findings-count"]) >= 1

    def test_directory_scan_merges_sarif_across_files(self, tmp_path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "clean.py").write_text(_CLEAN_SOURCE, encoding="utf-8")
        (pkg / "vuln.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(pkg),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "critical",  # HIGH finding shouldn't trip this
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        jsonschema.validate(sarif, SCHEMA)
        # Exactly one run: GitHub Code Scanning rejects multiple runs sharing
        # an upload category, so per-file SARIF runs must collapse into one.
        assert len(sarif["runs"]) == 1
        total_results = len(sarif["runs"][0]["results"])
        assert int(outputs["findings-count"]) == total_results
        assert total_results >= 1

    def test_directory_scan_dedupes_rules_across_files(self, tmp_path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "a.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")
        (pkg / "b.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(pkg),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "none",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        jsonschema.validate(sarif, SCHEMA)
        rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
        assert len(rule_ids) == len(set(rule_ids))
        assert len(sarif["runs"][0]["results"]) == 2  # one finding per file

    def test_directory_scan_excludes_venv(self, tmp_path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "clean.py").write_text(_CLEAN_SOURCE, encoding="utf-8")
        venv_dir = pkg / ".venv" / "lib"
        venv_dir.mkdir(parents=True)
        (venv_dir / "vendored.py").write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(pkg),
                "INPUT_FORMAT": "none",
                "INPUT_FAIL_ON": "high",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log  # only clean.py should have been scanned
        sarif = json.loads(Path(outputs["sarif-path"]).read_text(encoding="utf-8"))
        assert len(sarif["runs"]) == 1

    def test_report_files_written_when_format_not_none(self, tmp_path):
        server = tmp_path / "server.py"
        server.write_text(_VULNERABLE_SOURCE, encoding="utf-8")

        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(server),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "none",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        report_dir = Path(outputs["report-path"])
        assert report_dir.is_dir()
        md_files = list(report_dir.glob("*.md"))
        assert len(md_files) == 1

    def test_no_python_files_found(self, tmp_path):
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()

        rc, outputs, log = _run_script(
            empty_dir.parent,
            {
                "INPUT_PATH": str(empty_dir),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "high",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 0, log
        assert outputs["findings-count"] == "0"
        assert outputs["sarif-path"] == ""
        assert outputs["scan-status"] == "skipped"
        assert outputs["exit-code"] == "0"

    def test_missing_path_errors(self, tmp_path):
        rc, outputs, log = _run_script(
            tmp_path,
            {
                "INPUT_PATH": str(tmp_path / "does-not-exist"),
                "INPUT_FORMAT": "markdown",
                "INPUT_FAIL_ON": "high",
                "INPUT_LLM": "false",
                "INPUT_BASELINE": "",
            },
        )
        assert rc == 1, log
