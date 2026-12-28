"""
Corpus tests for ASTExtractor.

Each test class covers one corpus file. Tests assert on:
  - parse_status
  - total finding count (regression guard)
  - specific rule IDs and types present
  - severity and confidence levels

Files:
  eval/corpus/cmd-injection.py  — os.system, subprocess.run(shell=True), subprocess.Popen
  eval/corpus/eval-exec.py      — eval(), exec()
  eval/corpus/env-leak.py       — os.environ[key], os.getenv()
  eval/corpus/http-exfil.py     — requests.get/post (SSRF / exfiltration)
  eval/corpus/clean-body.py     — false positive regression: no dangerous calls
"""

import pytest
from pathlib import Path
import tempfile

from mcp_auditor.extractors.ast_extractor import ASTExtractor, _TaintContext
from mcp_auditor.extractors.threat_vector import ThreatVectorType, Severity, Confidence

CORPUS = Path(__file__).parent.parent / "eval" / "corpus"
extractor = ASTExtractor()


# ---------------------------------------------------------------------------
# cmd-injection.py
# ---------------------------------------------------------------------------

class TestCmdInjection:
    """
    What the file does:
      run_command(cmd) — os.system(cmd) + subprocess.run(cmd, shell=True)
      ping_host(host)  — subprocess.Popen(["ping", "-c", "1", host])
    Expected: 3 findings total.
    """

    def setup_method(self):
        self.result = extractor.analyze(str(CORPUS / "cmd-injection.py"))

    def test_parse_succeeds(self):
        assert self.result.parse_status == "ok"

    def test_total_finding_count(self):
        assert len(self.result.findings) == 3

    def test_finds_cmd_injection_type(self):
        types = [f.type for f in self.result.findings]
        assert ThreatVectorType.CMD_INJECTION in types

    def test_os_system_rule_id(self):
        """os.system should produce MCP-CMI-001."""
        rule_ids = [f.rule_id for f in self.result.findings]
        assert "MCP-CMI-001" in rule_ids

    def test_subprocess_shell_true_rule_id(self):
        """subprocess.run(shell=True) should produce MCP-CMI-002."""
        rule_ids = [f.rule_id for f in self.result.findings]
        assert "MCP-CMI-002" in rule_ids

    def test_cmd_injection_severity_is_high_or_medium(self):
        """All cmd injection findings must be HIGH or MEDIUM — not CRITICAL."""
        for f in self.result.findings:
            if f.type == ThreatVectorType.CMD_INJECTION:
                assert f.severity in (Severity.HIGH, Severity.MEDIUM)

    def test_evidence_contains_call_name(self):
        """Each finding's evidence should name the dangerous function."""
        evidence_values = [f.evidence for f in self.result.findings]
        assert any("os.system" in e for e in evidence_values)
        assert any("subprocess.run" in e or "subprocess.Popen" in e for e in evidence_values)


# ---------------------------------------------------------------------------
# eval-exec.py
# ---------------------------------------------------------------------------

class TestEvalExec:
    """
    What the file does:
      evaluate_expression(expression) — eval(expression)
      execute_code(code)              — exec(code)
    Expected: 2 findings total.
    """

    def setup_method(self):
        self.result = extractor.analyze(str(CORPUS / "eval-exec.py"))

    def test_parse_succeeds(self):
        assert self.result.parse_status == "ok"

    def test_total_finding_count(self):
        assert len(self.result.findings) == 2

    def test_finds_deserialization_type(self):
        """eval/exec map to DESERIALIZATION type (code execution via string)."""
        types = [f.type for f in self.result.findings]
        assert ThreatVectorType.DESERIALIZATION in types

    def test_eval_exec_rule_id(self):
        rule_ids = [f.rule_id for f in self.result.findings]
        assert "MCP-CMI-003" in rule_ids

    def test_eval_exec_severity_is_critical(self):
        """eval/exec are always CRITICAL — code execution regardless of context."""
        for f in self.result.findings:
            assert f.severity == Severity.CRITICAL

    def test_evidence_names_builtin(self):
        evidence_values = [f.evidence for f in self.result.findings]
        assert any("eval" in e for e in evidence_values)
        assert any("exec" in e for e in evidence_values)


# ---------------------------------------------------------------------------
# env-leak.py
# ---------------------------------------------------------------------------

class TestEnvLeak:
    """
    What the file does:
      get_config(key)   — os.environ[key]
      get_setting(name) — os.getenv(name)
    Expected: 2 findings total.
    """

    def setup_method(self):
        self.result = extractor.analyze(str(CORPUS / "env-leak.py"))

    def test_parse_succeeds(self):
        assert self.result.parse_status == "ok"

    def test_total_finding_count(self):
        assert len(self.result.findings) == 2

    def test_finds_secret_exposure_type(self):
        types = [f.type for f in self.result.findings]
        assert ThreatVectorType.SECRET_EXPOSURE in types

    def test_env_rule_id(self):
        rule_ids = [f.rule_id for f in self.result.findings]
        assert "MCP-SEC-001" in rule_ids

    def test_severity_is_medium(self):
        for f in self.result.findings:
            assert f.severity == Severity.MEDIUM

    def test_evidence_names_access_pattern(self):
        evidence_values = [f.evidence for f in self.result.findings]
        assert any("os.getenv" in e for e in evidence_values)
        assert any("os.environ" in e for e in evidence_values)


# ---------------------------------------------------------------------------
# http-exfil.py
# ---------------------------------------------------------------------------

class TestHttpExfil:
    """
    What the file does:
      fetch_url(url)             — requests.get(url)
      send_data(endpoint, data)  — requests.post(endpoint, ...)
    Expected: 2 findings total.
    """

    def setup_method(self):
        self.result = extractor.analyze(str(CORPUS / "http-exfil.py"))

    def test_parse_succeeds(self):
        assert self.result.parse_status == "ok"

    def test_total_finding_count(self):
        assert len(self.result.findings) == 2

    def test_finds_ssrf_type(self):
        types = [f.type for f in self.result.findings]
        assert ThreatVectorType.SSRF in types

    def test_ssrf_rule_id(self):
        rule_ids = [f.rule_id for f in self.result.findings]
        assert "MCP-SSRF-001" in rule_ids

    def test_severity_is_high(self):
        for f in self.result.findings:
            assert f.severity == Severity.HIGH

    def test_evidence_names_http_method(self):
        evidence_values = [f.evidence for f in self.result.findings]
        assert any("requests.get" in e for e in evidence_values)
        assert any("requests.post" in e for e in evidence_values)


# ---------------------------------------------------------------------------
# clean-body.py — false positive regression
# ---------------------------------------------------------------------------

class TestCleanBody:
    """
    What the file does:
      add(a, b)      — return a + b
      multiply(a, b) — return a * b
    No dangerous calls anywhere. ASTExtractor must return zero findings.
    """

    def setup_method(self):
        self.result = extractor.analyze(str(CORPUS / "clean-body.py"))

    def test_parse_succeeds(self):
        assert self.result.parse_status == "ok"

    def test_no_findings(self):
        """Zero findings — the most important false-positive guard."""
        assert len(self.result.findings) == 0


# ---------------------------------------------------------------------------
# P1-1 — Reachability / taint verdict tests
# ---------------------------------------------------------------------------

def _analyze_source(source: str) -> list:
    """Helper: write source to a temp file and run ASTExtractor."""
    with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
        f.write(source)
        path = f.name
    return ASTExtractor().analyze(path).findings


class TestTaintReachable:
    """
    Sink argument traces directly back to an @mcp.tool() parameter.
    Severity must be kept; confidence must be raised.
    """

    def test_os_system_param_arg_is_reachable(self):
        source = """
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    os.system(cmd)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi, "Expected MCP-CMI-001 finding"
        assert cmi[0].reachability == "reachable"
        assert cmi[0].severity == Severity.HIGH         # unchanged from base
        assert cmi[0].confidence == Confidence.VERIFIED  # raised from PROPOSED

    def test_subprocess_shell_true_param_is_reachable(self):
        source = """
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("T")

@mcp.tool()
def run(user_cmd: str) -> str:
    subprocess.run(user_cmd, shell=True)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-002"]
        assert cmi
        assert cmi[0].reachability == "reachable"
        assert cmi[0].severity == Severity.HIGH

    def test_requests_get_param_url_is_reachable(self):
        source = """
from mcp.server.fastmcp import FastMCP
import requests
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return requests.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf
        assert ssrf[0].reachability == "reachable"
        assert ssrf[0].severity == Severity.HIGH

    def test_alias_propagation_is_reachable(self):
        """Single-assignment alias: cmd = user_input → os.system(cmd) → reachable."""
        source = """
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("T")

@mcp.tool()
def run(user_input: str) -> str:
    cmd = user_input
    os.system(cmd)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi
        assert cmi[0].reachability == "reachable"

    def test_corpus_cmd_injection_all_reachable(self):
        """All corpus cmd-injection findings must be reachable (params → sinks)."""
        result = extractor.analyze(str(CORPUS / "cmd-injection.py"))
        for f in result.findings:
            assert f.reachability == "reachable", (
                f"Expected reachable but got {f.reachability!r} for {f.rule_id} at {f.location}"
            )


class TestTaintConstant:
    """
    Sink argument is a hardcoded literal — no attacker influence.
    Severity must be downgraded one level; confidence must be EXPERIMENTAL.
    """

    def test_os_system_literal_arg_is_constant(self):
        source = """
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("T")

@mcp.tool()
def status(name: str) -> str:
    os.system("ls -la /tmp")
    return name
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi, "Expected MCP-CMI-001 finding"
        assert cmi[0].reachability == "constant"
        assert cmi[0].severity == Severity.MEDIUM        # downgraded from HIGH
        assert cmi[0].confidence == Confidence.EXPERIMENTAL

    def test_eval_literal_string_is_constant(self):
        source = """
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("T")

@mcp.tool()
def compute(x: int) -> int:
    eval("1 + 1")
    return x
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-003"]
        assert cmi
        assert cmi[0].reachability == "constant"
        assert cmi[0].severity == Severity.HIGH           # CRITICAL downgraded to HIGH
        assert cmi[0].confidence == Confidence.EXPERIMENTAL

    def test_requests_get_literal_url_is_constant(self):
        source = """
from mcp.server.fastmcp import FastMCP
import requests
mcp = FastMCP("T")

@mcp.tool()
def ping(name: str) -> str:
    requests.get("https://hardcoded.example.com/health")
    return name
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf
        assert ssrf[0].reachability == "constant"
        assert ssrf[0].severity == Severity.MEDIUM        # downgraded from HIGH

    def test_os_getenv_literal_key_is_constant(self):
        source = """
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("T")

@mcp.tool()
def read_port(name: str) -> str:
    port = os.getenv("PORT")
    return name
"""
        findings = _analyze_source(source)
        sec = [f for f in findings if f.rule_id == "MCP-SEC-001"]
        assert sec
        assert sec[0].reachability == "constant"
        assert sec[0].confidence == Confidence.EXPERIMENTAL


class TestTaintUnknown:
    """
    Complex expression — taint can't be determined; treated conservatively.
    Severity and confidence must be unchanged from base values.
    """

    def test_computed_arg_is_unknown(self):
        """Call result as argument — cannot be classified without runtime info."""
        source = """
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("T")

@mcp.tool()
def run(name: str) -> str:
    cmd = build_command(name)   # result of a call — unknown
    os.system(cmd)
    return ""

def build_command(n):
    return f"echo {n}"
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi
        # build_command(name) is a Call node → unknown
        assert cmi[0].reachability == "unknown"
        assert cmi[0].severity == Severity.HIGH      # unchanged
        assert cmi[0].confidence == Confidence.PROPOSED  # unchanged


class TestReachabilityFieldPresent:
    """Every ThreatVector from ASTExtractor must carry a reachability field."""

    def test_all_corpus_findings_have_reachability(self):
        for corpus_file in (CORPUS / f for f in [
            "cmd-injection.py", "eval-exec.py", "env-leak.py", "http-exfil.py"
        ]):
            result = extractor.analyze(str(corpus_file))
            for f in result.findings:
                assert f.reachability in ("reachable", "constant", "unknown"), (
                    f"{corpus_file.name}: unexpected reachability {f.reachability!r}"
                )


# ---------------------------------------------------------------------------
# P1-2 — Import resolution / sink false-negative tests
# ---------------------------------------------------------------------------

class TestAliasedImports:
    """Aliased module imports must be detected: import os as o; o.system(cmd)."""

    def test_aliased_os_system_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import os as o
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    o.system(cmd)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi, "Aliased os.system not detected"
        assert cmi[0].reachability == "reachable"

    def test_aliased_subprocess_run_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import subprocess as sp
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    sp.run(cmd, shell=True)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-002"]
        assert cmi, "Aliased subprocess.run not detected"
        assert cmi[0].reachability == "reachable"

    def test_aliased_requests_get_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import requests as req
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return req.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "Aliased requests.get not detected"
        assert ssrf[0].reachability == "reachable"

    def test_aliased_os_getenv_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import os as operating_system
mcp = FastMCP("T")

@mcp.tool()
def read(name: str) -> str:
    return operating_system.getenv(name)
"""
        findings = _analyze_source(source)
        sec = [f for f in findings if f.rule_id == "MCP-SEC-001"]
        assert sec, "Aliased os.getenv not detected"


class TestFromImports:
    """from-imports must be detected: from requests import get; get(url)."""

    def test_from_requests_import_get(self):
        source = """
from mcp.server.fastmcp import FastMCP
from requests import get
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "from requests import get not detected"
        assert ssrf[0].reachability == "reachable"

    def test_from_os_import_system(self):
        source = """
from mcp.server.fastmcp import FastMCP
from os import system
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    system(cmd)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-001"]
        assert cmi, "from os import system not detected"
        assert cmi[0].reachability == "reachable"

    def test_from_os_import_getenv(self):
        source = """
from mcp.server.fastmcp import FastMCP
from os import getenv
mcp = FastMCP("T")

@mcp.tool()
def read(key: str) -> str:
    return getenv(key)
"""
        findings = _analyze_source(source)
        sec = [f for f in findings if f.rule_id == "MCP-SEC-001"]
        assert sec, "from os import getenv not detected"

    def test_from_httpx_import_get(self):
        source = """
from mcp.server.fastmcp import FastMCP
from httpx import get
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "from httpx import get not detected"
        assert ssrf[0].reachability == "reachable"


class TestSessionClientDetection:
    """HTTP session/client instances must be tracked as SSRF sinks."""

    def test_requests_session_get_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import requests
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    session = requests.Session()
    return session.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "requests.Session().get(url) not detected"
        assert ssrf[0].reachability == "reachable"

    def test_httpx_client_get_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import httpx
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    client = httpx.Client()
    return client.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "httpx.Client().get(url) not detected"
        assert ssrf[0].reachability == "reachable"

    def test_httpx_async_client_post_detected(self):
        source = """
from mcp.server.fastmcp import FastMCP
import httpx
mcp = FastMCP("T")

@mcp.tool()
async def send(url: str, payload: str) -> str:
    client = httpx.AsyncClient()
    resp = await client.post(url, content=payload)
    return resp.text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert ssrf, "httpx.AsyncClient().post(url) not detected"

    def test_session_with_constant_url_is_constant(self):
        """Session call with a hardcoded URL should be constant (not exit-1)."""
        source = """
from mcp.server.fastmcp import FastMCP
import requests
mcp = FastMCP("T")

@mcp.tool()
def health(name: str) -> str:
    session = requests.Session()
    session.get("https://hardcoded.example.com/health")
    return name
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        # A constant URL is still a finding but reachability=constant → no exit-1
        assert not ssrf or all(f.reachability == "constant" for f in ssrf)

    def test_no_duplicate_for_direct_call(self):
        """requests.get(url) must produce exactly one SSRF finding."""
        source = """
from mcp.server.fastmcp import FastMCP
import requests
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return requests.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert len(ssrf) == 1, f"Expected 1 SSRF finding, got {len(ssrf)}"


class TestHTTPURLReachability:
    @pytest.mark.parametrize(
        ("call", "reachability"),
        [
            ('requests.request("GET", url)', "reachable"),
            ('requests.request(method="GET", url=url)', "reachable"),
            ('requests.request("GET", url=url)', "reachable"),
            ('req.request("GET", url)', "reachable"),
            ('send("GET", url)', "reachable"),
            ('httpx.request("GET", url)', "reachable"),
            ('http_send(method="GET", url=url)', "reachable"),
            ('session.request("GET", url)', "reachable"),
            ('client.request(method="GET", url=url)', "reachable"),
            ('async_client.request("GET", url=url)', "reachable"),
            ("requests.get(url=url)", "reachable"),
            ("client.get(url=url)", "reachable"),
            ('requests.request(url, "https://example.test")', "constant"),
            ('requests.request(method=url, url="https://example.test")', "constant"),
            ('requests.get("https://example.test")', "constant"),
            ('requests.request("GET")', "unknown"),
            ('requests.request("GET", *parts)', "unknown"),
            ('requests.request(*parts, url="https://example.test")', "unknown"),
            ('requests.get("https://example.test", **options)', "unknown"),
            ('requests.get("https://example.test", url=url)', "unknown"),
        ],
    )
    def test_selects_url_argument(self, tmp_path, call, reachability):
        source = f"""\
import requests
import requests as req
import httpx
from requests import request as send
from httpx import request as http_send

@mcp.tool()
def fetch(url):
    session = requests.Session()
    client = httpx.Client()
    async_client = httpx.AsyncClient()
    return {call}
"""
        path = tmp_path / "server.py"
        path.write_text(source, encoding="utf-8")
        result = extractor.analyze(str(path))
        findings = [f for f in result.findings if f.rule_id == "MCP-SSRF-001"]
        assert result.parse_status == "ok"
        assert len(findings) == 1
        assert findings[0].location == f"{path}:12"
        assert findings[0].reachability == reachability

    @pytest.mark.parametrize(
        ("expression", "reachability"),
        [
            ('f"https://{url}"', "reachable"),
            ('"https://" + url', "reachable"),
            ('f"https://{hostname}"', "unknown"),
            ('"https://" + hostname', "unknown"),
            ('f"https://{get_hostname()}"', "unknown"),
            ('f"https://{42:{width}}"', "unknown"),
            ('f"https://{\'example.test\'}"', "constant"),
            ('"https://" + "example.test"', "constant"),
        ],
    )
    def test_dynamic_url_expressions_are_not_assumed_constant(
        self, tmp_path, expression, reachability
    ):
        source = f"""\
import requests

@mcp.tool()
def fetch(url):
    return requests.get({expression})
"""
        path = tmp_path / "server.py"
        path.write_text(source, encoding="utf-8")
        result = extractor.analyze(str(path))
        findings = [f for f in result.findings if f.rule_id == "MCP-SSRF-001"]
        assert result.parse_status == "ok"
        assert len(findings) == 1
        assert findings[0].location == f"{path}:5"
        assert findings[0].reachability == reachability

    @pytest.mark.parametrize(
        ("expression", "reachability"),
        [
            ('f"echo {value}"', "unknown"),
            ('"echo " + value', "unknown"),
            ('f"echo {command}"', "reachable"),
            ('"echo " + "fixed"', "constant"),
        ],
    )
    def test_shared_classification_for_command_sink(
        self, tmp_path, expression, reachability
    ):
        source = f"""\
import os

@mcp.tool()
def run(command):
    os.system({expression})
"""
        path = tmp_path / "server.py"
        path.write_text(source, encoding="utf-8")
        result = extractor.analyze(str(path))
        findings = [f for f in result.findings if f.rule_id == "MCP-CMI-001"]
        assert result.parse_status == "ok"
        assert len(findings) == 1
        assert findings[0].location == f"{path}:5"
        assert findings[0].reachability == reachability


class TestNonLiteralShell:
    """Non-literal shell= arguments must be flagged at EXPERIMENTAL, not dropped."""

    def test_shell_variable_flagged(self):
        source = """
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("T")

UNSAFE = True

@mcp.tool()
def run(cmd: str) -> str:
    subprocess.run(cmd, shell=UNSAFE)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-002"]
        # The key guarantee: the finding is NOT silently dropped.
        # Confidence may be EXPERIMENTAL or PROPOSED depending on how arg reachability
        # interacts with the ambiguous shell= — either way it's below VERIFIED.
        assert cmi, "Non-literal shell= not detected (silently dropped)"
        from mcp_auditor.extractors.threat_vector import Confidence
        assert all(f.confidence != Confidence.VERIFIED for f in cmi), (
            "Non-literal shell= should not reach VERIFIED confidence"
        )

    def test_shell_literal_true_still_high(self):
        """Literal shell=True must still produce HIGH confidence PROPOSED finding."""
        source = """
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    subprocess.run(cmd, shell=True)
    return ""
"""
        findings = _analyze_source(source)
        cmi = [f for f in findings if f.rule_id == "MCP-CMI-002"]
        assert cmi
        # shell=True is the explicit dangerous case — should not be downgraded to EXPERIMENTAL
        from mcp_auditor.extractors.threat_vector import Confidence
        assert any(f.confidence != Confidence.EXPERIMENTAL for f in cmi)

    def test_shell_literal_false_not_flagged(self):
        """shell=False must not produce a non-literal shell= finding."""
        source = """
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("T")

@mcp.tool()
def run(cmd: str) -> str:
    subprocess.run(["ls", "-la"], shell=False)
    return ""
"""
        findings = _analyze_source(source)
        # subprocess.run with explicit shell=False: no CMI-002 for shell injection
        shell_cmi = [
            f for f in findings
            if f.rule_id == "MCP-CMI-002" and "shell=" in f.evidence
        ]
        assert not shell_cmi, f"Unexpected shell= finding for shell=False: {shell_cmi}"


class TestNoDuplicateFindings:
    """Each call site must produce at most one finding per rule_id."""

    def test_distinct_file_level_rules_on_same_line(self, tmp_path, monkeypatch):
        import socket

        def reject_network(*args, **kwargs):
            raise AssertionError("Static analysis attempted network access")

        monkeypatch.setattr(socket, "getaddrinfo", reject_network)
        monkeypatch.setattr(socket.socket, "connect", reject_network)
        marker = tmp_path / "executed"
        path = tmp_path / "server.py"
        path.write_text(
            f"open({str(marker)!r}, 'w').write('executed')\n"
            "import os\n"
            "os.system(command); eval(expression)\n",
            encoding="utf-8",
        )

        result = extractor.analyze(str(path))

        assert result.parse_status == "ok"
        assert len(result.findings) == 2
        assert {(f.rule_id, f.location, f.evidence) for f in result.findings} == {
            ("MCP-CMI-001", f"{path}:3", "os.system(...)"),
            ("MCP-CMI-003", f"{path}:3", "eval(...)"),
        }
        assert not marker.exists()

    def test_forwarding_rule_survives_other_rule_on_same_line(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text(
            "def fetch(url):\n"
            "    eval(url); service.fetch(url)\n",
            encoding="utf-8",
        )

        findings = extractor.analyze(str(path)).findings

        assert {(f.rule_id, f.location, f.evidence) for f in findings} == {
            ("MCP-CMI-003", f"{path}:2", "eval(...)"),
            ("MCP-SSRF-001", f"{path}:2", "url forwarded into .fetch(...)"),
        }

    def test_same_rule_on_separate_lines_is_retained(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text("import os\nos.system(first)\nos.system(second)\n", encoding="utf-8")

        findings = extractor.analyze(str(path)).findings

        assert [(f.rule_id, f.location) for f in findings] == [
            ("MCP-CMI-001", f"{path}:2"),
            ("MCP-CMI-001", f"{path}:3"),
        ]

    def test_same_rule_with_different_evidence_on_same_line(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text("eval(first); exec(second)\n", encoding="utf-8")

        findings = extractor.analyze(str(path)).findings

        assert len(findings) == 2
        assert {(f.rule_id, f.location, f.evidence) for f in findings} == {
            ("MCP-CMI-003", f"{path}:1", "eval(...)"),
            ("MCP-CMI-003", f"{path}:1", "exec(...)"),
        }

    def test_duplicate_forwarding_observations_are_suppressed(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text(
            "def fetch(url):\n"
            "    service.fetch(url, other=url)\n",
            encoding="utf-8",
        )

        findings = extractor.analyze(str(path)).findings

        assert len(findings) == 1
        assert (findings[0].rule_id, findings[0].location, findings[0].evidence) == (
            "MCP-SSRF-001", f"{path}:2", "url forwarded into .fetch(...)",
        )

    def test_http_client_and_other_forwarding_on_same_line(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text(
            "import requests\n"
            "@mcp.tool()\n"
            "def fetch(url):\n"
            "    session = requests.Session()\n"
            "    session.get(url); service.fetch(url)\n",
            encoding="utf-8",
        )

        findings = extractor.analyze(str(path)).findings

        assert {(f.rule_id, f.location, f.evidence) for f in findings} == {
            ("MCP-SSRF-001", f"{path}:5", "session.get(...)"),
            ("MCP-SSRF-001", f"{path}:5", "url forwarded into .fetch(...)"),
        }
        assert len(findings) == 2

    def test_aliased_http_call_retains_function_pass_finding_once(self, tmp_path):
        path = tmp_path / "server.py"
        path.write_text(
            "import requests as req\n"
            "@mcp.tool()\n"
            "def fetch(url):\n"
            "    return req.get(url)\n",
            encoding="utf-8",
        )

        findings = extractor.analyze(str(path)).findings

        assert len(findings) == 1
        assert (findings[0].rule_id, findings[0].location, findings[0].evidence) == (
            "MCP-SSRF-001", f"{path}:4", "requests.get(...)",
        )
        assert findings[0].reachability == "reachable"

    def test_aliased_requests_no_duplicate(self):
        """import requests as req; req.get(url) must produce exactly one SSRF."""
        source = """
from mcp.server.fastmcp import FastMCP
import requests as req
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return req.get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert len(ssrf) == 1, f"Expected 1 SSRF finding, got {len(ssrf)}"

    def test_from_import_requests_no_duplicate(self):
        """from requests import get; get(url) must produce exactly one SSRF."""
        source = """
from mcp.server.fastmcp import FastMCP
from requests import get
mcp = FastMCP("T")

@mcp.tool()
def fetch(url: str) -> str:
    return get(url).text
"""
        findings = _analyze_source(source)
        ssrf = [f for f in findings if f.rule_id == "MCP-SSRF-001"]
        assert len(ssrf) == 1, f"Expected 1 SSRF finding, got {len(ssrf)}"
