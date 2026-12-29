"""
ASTExtractor

Walks the AST of a Python file to detect dangerous code patterns in
MCP tool function bodies:

  1. Command injection  — os.system, os.popen, subprocess.* with shell=True
  2. Code execution     — eval(), exec()
  3. Secret exposure    — os.environ subscript, os.getenv()
  4. SSRF / exfiltration — requests.get/post/put/patch/delete

WHY SEPARATE FROM ToolDescriptionAnalyzer:
All 3 confirmed corpus exploits live in docstrings. But in the wild, MCP
servers also contain dangerous code patterns that can be exploited if the
LLM is tricked into calling them with attacker-controlled arguments.
This extractor covers the code-body attack surface.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import List

from .threat_vector import (
    Confidence,
    Severity,
    ScanResult,
    ThreatVector,
    ThreatVectorType,
)

# P3-4: files larger than this are skipped rather than read fully into memory
# and parsed — a huge file (accidentally vendored data, a malicious oversized
# payload) should produce a clear warning, not an unbounded-memory hang.
_MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request"}


# ---------------------------------------------------------------------------
# Low-level AST helpers
# ---------------------------------------------------------------------------

def _is_attr_call(node: ast.Call, module: str, attr: str) -> bool:
    """Return True if node is module.attr(...)."""
    return (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == module
        and node.func.attr == attr
    )


def _has_shell_true(node: ast.Call) -> bool:
    """Return True if the Call has a shell=True keyword argument."""
    for kw in node.keywords:
        if (
            kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
        ):
            return True
    return False


def _is_bare_call(node: ast.Call, name: str) -> bool:
    """Return True if node is a bare builtin call like eval(...) or exec(...)."""
    return isinstance(node.func, ast.Name) and node.func.id == name


def _has_shell_nonliteral(node: ast.Call) -> bool:
    """
    Return True if the Call has a shell= keyword that is NOT a literal False
    and NOT a literal True (which is handled by _has_shell_true).

    When shell= is a variable or attribute (e.g. shell=flag, shell=cfg.shell),
    the value is unknown at static analysis time.  These cases are emitted at
    reduced confidence instead of being silently dropped.
    """
    for kw in node.keywords:
        if kw.arg == "shell":
            if isinstance(kw.value, ast.Constant):
                # Literal True/False — handled elsewhere, not "non-literal"
                return False
            # Anything else (Name, Attribute, BoolOp, …) is non-literal
            return True
    return False


# ---------------------------------------------------------------------------
# P1-2 — Per-file import resolution
# ---------------------------------------------------------------------------

class _ImportMap:
    """
    Per-file import resolution table built from the module's top-level imports.

    Resolves two patterns:
      import X as Y            → alias_map: {"Y": "X"}
      from X import Y [as Z]   → from_map:  {"Z": ("X", "Y")}

    Use ``matches(node, module, attr)`` to test whether a Call node resolves
    to ``module.attr(...)`` under any of the above transformations.
    """

    def __init__(self, tree: ast.Module) -> None:
        # local_alias → canonical_module  (e.g. "req" → "requests")
        self._alias_map: dict[str, str] = {}
        # local_name → (canonical_module, original_attr)  (e.g. "get" → ("requests", "get"))
        self._from_map: dict[str, tuple[str, str]] = {}
        self._rebound_names: set[str] = set()
        self._rebound_attributes: set[str] = set()
        self._relative_import_names: set[str] = set()
        self._import_bindings: dict[str, set[tuple[str, str]]] = {}
        self._build(tree)

    def _build(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self._rebound_names.add(node.id)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self._rebound_attributes.add(node.attr)
            elif isinstance(node, ast.arg):
                self._rebound_names.add(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._rebound_names.add(node.name)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self._rebound_names.add(node.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname if alias.asname else alias.name
                    self._alias_map[local] = alias.name
                    self._import_bindings.setdefault(local, set()).add((alias.name, ""))
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    local = alias.asname if alias.asname else alias.name
                    self._from_map[local] = (module, alias.name)
                    self._import_bindings.setdefault(local, set()).add((module, alias.name))
                    if node.level:
                        self._relative_import_names.add(local)

    def resolve_attr_module(self, local_name: str) -> str:
        """
        Return the canonical module name for a local identifier.
        Falls back to the identifier itself when not in the alias map.
        """
        return self._alias_map.get(local_name, local_name)

    def is_attr_call(self, node: ast.Call, canonical_module: str, attr: str) -> bool:
        """
        Return True if node is ``<local>.attr(...)`` where ``<local>`` resolves
        to ``canonical_module`` via ``import canonical_module as <local>``.
        """
        if not isinstance(node.func, ast.Attribute):
            return False
        if not isinstance(node.func.value, ast.Name):
            return False
        resolved = self._alias_map.get(node.func.value.id, node.func.value.id)
        return resolved == canonical_module and node.func.attr == attr

    def is_from_import_call(self, node: ast.Call, canonical_module: str, attr: str) -> bool:
        """
        Return True if node is a bare ``attr(...)`` call that came from
        ``from canonical_module import attr``.
        """
        if not isinstance(node.func, ast.Name):
            return False
        entry = self._from_map.get(node.func.id)
        return entry is not None and entry[0] == canonical_module and entry[1] == attr

    def is_from_import_name(self, node: ast.expr, canonical_module: str, names: set[str]) -> bool:
        if not isinstance(node, ast.Name):
            return False
        entry = self._from_map.get(node.id)
        return (
            node.id not in self._rebound_names
            and node.id not in self._relative_import_names
            and len(self._import_bindings.get(node.id, ())) == 1
            and entry is not None
            and entry[0] == canonical_module
            and entry[1] in names
            and entry[1] not in self._rebound_attributes
        )

    def is_imported_module_attribute(self, name: str, canonical_module: str, attr: str) -> bool:
        return (
            name not in self._rebound_names
            and attr not in self._rebound_attributes
            and len(self._import_bindings.get(name, ())) == 1
            and self._alias_map.get(name) == canonical_module
        )

    def matches(self, node: ast.Call, canonical_module: str, attr: str) -> bool:
        """
        Return True if node is any form of ``canonical_module.attr(...)`` call:
          - ``canonical_module.attr(...)``          (direct)
          - ``alias.attr(...)`` after aliased import (is_attr_call)
          - ``attr(...)`` after from-import          (is_from_import_call)
        """
        return (
            self.is_attr_call(node, canonical_module, attr)
            or self.is_from_import_call(node, canonical_module, attr)
        )


# ---------------------------------------------------------------------------
# P1-1 — Intra-procedural taint analysis
# ---------------------------------------------------------------------------

class _TaintContext:
    """
    Lightweight single-pass taint context scoped to one function body.

    Sources: parameters of the enclosing @mcp.tool() function.
    Propagation: direct use, simple single-assignment alias (x = param).
    Sinks: classified on demand by _classify_node().

    Scope documented boundary:
      - Intra-procedural only — no cross-function tracking.
      - Single-pass — only explicit `name = param` assignments tracked.
      - f-strings and binary concat that include a tainted name → reachable.
      - Anything more complex → unknown (conservative).
    """

    def __init__(self, func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # All parameter names are taint sources
        self._tainted: set[str] = {arg.arg for arg in func_node.args.args}
        # Walk the body once to propagate simple assignments: x = param
        self._propagate(func_node)

    def _propagate(self, func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Single-pass: record `alias = tainted_name` assignments."""
        for node in ast.walk(func_node):
            if not isinstance(node, ast.Assign):
                continue
            # RHS must be a single tainted Name
            if not isinstance(node.value, ast.Name):
                continue
            if node.value.id not in self._tainted:
                continue
            # LHS: propagate to simple Name targets
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._tainted.add(target.id)

    def _node_is_tainted(self, node: ast.expr) -> bool:
        """Return True if node contains any tainted name."""
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self._tainted:
                return True
        return False

    @staticmethod
    def _is_constant_expression(node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(_TaintContext._is_constant_expression(value) for value in node.values)
        if isinstance(node, ast.FormattedValue):
            return (
                _TaintContext._is_constant_expression(node.value)
                and (node.format_spec is None or _TaintContext._is_constant_expression(node.format_spec))
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return (
                _TaintContext._is_constant_expression(node.left)
                and _TaintContext._is_constant_expression(node.right)
            )
        return False

    def classify(self, arg_node: ast.expr) -> str:
        """
        Classify one call argument AST node.

        Returns one of:
          "reachable"  — argument contains a tainted (parameter-derived) name
          "constant"   — argument is a literal constant with no tainted name
          "unknown"    — expression is complex; treated conservatively
        """
        # Pure constant literal
        if isinstance(arg_node, ast.Constant):
            return "constant"

        # Direct name reference
        if isinstance(arg_node, ast.Name):
            if arg_node.id in self._tainted:
                return "reachable"
            # Name is not a literal — it could be assigned from anything
            # (function call result, attribute, etc.); treat conservatively.
            return "unknown"

        # List literal (e.g. subprocess.Popen(["cmd", user_arg, ...]))
        # Common in subprocess.Popen argv — tainted if any element is tainted.
        if isinstance(arg_node, ast.List):
            if self._node_is_tainted(arg_node):
                return "reachable"
            if all(isinstance(elt, ast.Constant) for elt in arg_node.elts):
                return "constant"
            return "unknown"

        # f-strings and concatenations can contain nonliteral, untracked values.
        if isinstance(arg_node, ast.JoinedStr) or (
            isinstance(arg_node, ast.BinOp) and isinstance(arg_node.op, ast.Add)
        ):
            if self._node_is_tainted(arg_node):
                return "reachable"
            return "constant" if self._is_constant_expression(arg_node) else "unknown"

        # Everything else (subscripts, call results, attribute chains, etc.)
        return "unknown"


def _adjust_for_reachability(
    severity: "Severity",
    confidence: "Confidence",
    reachability: str,
) -> "tuple[Severity, Confidence]":
    """
    Apply the standard severity/confidence adjustment based on reachability.

      reachable → keep severity; upgrade confidence to VERIFIED (if not already)
      constant  → downgrade severity one level; downgrade confidence to EXPERIMENTAL
      unknown   → keep severity and confidence unchanged (conservative)
    """
    from .threat_vector import Severity, Confidence  # local import avoids circular

    _SEV_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

    if reachability == "reachable":
        new_sev = severity
        # Raise confidence — we have a confirmed flow from source to sink
        conf_map = {
            Confidence.EXPERIMENTAL: Confidence.PROPOSED,
            Confidence.PROPOSED: Confidence.VERIFIED,
            Confidence.VERIFIED: Confidence.VERIFIED,
        }
        new_conf = conf_map.get(confidence, confidence)
    elif reachability == "constant":
        # Downgrade severity by one level
        idx = _SEV_ORDER.index(severity)
        new_sev = _SEV_ORDER[max(0, idx - 1)]
        new_conf = Confidence.EXPERIMENTAL
    else:  # unknown
        new_sev = severity
        new_conf = confidence

    return new_sev, new_conf


def _collect_http_client_locals(
    tree: ast.Module,
    import_map: "_ImportMap | None" = None,
) -> frozenset[str]:
    """
    Return the set of local names assigned from HTTP client constructors.

    Recognises:
      session = requests.Session()
      client  = httpx.Client()
      client  = httpx.AsyncClient()

    and their aliased / from-import variants when import_map is provided.
    Method calls on these names are treated as HTTP sinks by _detect_http_calls.
    """
    CLIENT_CONSTRUCTORS: list[tuple[str, str]] = [
        ("requests", "Session"),
        ("httpx", "Client"),
        ("httpx", "AsyncClient"),
    ]
    result: set[str] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not isinstance(node.value, ast.Call):
            continue
        call = node.value
        for mod, cls in CLIENT_CONSTRUCTORS:
            matched = _is_attr_call(call, mod, cls)
            if not matched and import_map is not None:
                matched = import_map.matches(call, mod, cls)
            if matched:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        result.add(target.id)

    return frozenset(result)


# ---------------------------------------------------------------------------
# Detectors — one per attack class, each returns list[ThreatVector]
# All detectors now accept an optional _TaintContext for reachability.
# ---------------------------------------------------------------------------

def _detect_cmd_injection(
    tree: ast.Module,
    file_path: str,
    taint: "_TaintContext | None" = None,
    import_map: "_ImportMap | None" = None,
) -> list[ThreatVector]:
    """
    Detect shell command execution patterns:
      - os.system / os.popen: always invoke /bin/sh, no flag needed
      - subprocess.run/call/check_call/check_output with shell=True: shell injection
      - subprocess.Popen: flag regardless — attacker-controlled argv is still dangerous
      - subprocess.* with non-literal shell= argument: flagged at EXPERIMENTAL confidence

    Aliased imports and from-imports are resolved via import_map when provided.
    """
    findings: list[ThreatVector] = []

    OS_SHELL_CALLS = {"system", "popen"}
    SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # os.system / os.popen — direct, aliased, or from-import
        for fn in OS_SHELL_CALLS:
            matched = _is_attr_call(node, "os", fn) or (
                import_map is not None and import_map.matches(node, "os", fn)
            )
            if not matched:
                continue
            arg_node = node.args[0] if node.args else None
            reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
            sev, conf = _adjust_for_reachability(Severity.HIGH, Confidence.PROPOSED, reach)
            findings.append(ThreatVector(
                rule_id="MCP-CMI-001",
                type=ThreatVectorType.CMD_INJECTION,
                severity=sev,
                confidence=conf,
                location=f"{file_path}:{node.lineno}",
                evidence=f"os.{fn}(...)",
                description=(
                    f"os.{fn}() always passes its argument to /bin/sh. "
                    f"If attacker-controlled input reaches this call, arbitrary "
                    f"shell commands execute on the host running the MCP server."
                ),
                owasp_llm="LLM08",
                reachability=reach,
            ))

        # subprocess.* — direct, aliased, or from-import
        for fn in SUBPROCESS_CALLS:
            matched = _is_attr_call(node, "subprocess", fn) or (
                import_map is not None and import_map.matches(node, "subprocess", fn)
            )
            if not matched:
                continue

            arg_node = node.args[0] if node.args else None
            reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"

            if _has_shell_true(node):
                sev, conf = _adjust_for_reachability(Severity.HIGH, Confidence.PROPOSED, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-CMI-002",
                    type=ThreatVectorType.CMD_INJECTION,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence=f"subprocess.{fn}(..., shell=True)",
                    description=(
                        f"subprocess.{fn}() called with shell=True passes the command "
                        f"string to /bin/sh. Shell metacharacters (;, |, &&, $()) become "
                        f"active if any part of the command is attacker-controlled."
                    ),
                    owasp_llm="LLM08",
                    reachability=reach,
                ))
            elif _has_shell_nonliteral(node):
                # shell= is present but not a literal — value unknown at static analysis time.
                # Emit at reduced confidence rather than silently dropping.
                sev, conf = _adjust_for_reachability(Severity.MEDIUM, Confidence.EXPERIMENTAL, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-CMI-002",
                    type=ThreatVectorType.CMD_INJECTION,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence=f"subprocess.{fn}(..., shell=<variable>)",
                    description=(
                        f"subprocess.{fn}() is called with a non-literal shell= argument. "
                        f"If the argument resolves to True at runtime, shell metacharacter "
                        f"injection is possible. Review the value of the shell= argument."
                    ),
                    owasp_llm="LLM08",
                    reachability=reach,
                ))
            elif fn == "Popen":
                sev, conf = _adjust_for_reachability(Severity.MEDIUM, Confidence.EXPERIMENTAL, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-CMI-002",
                    type=ThreatVectorType.CMD_INJECTION,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence="subprocess.Popen(...)",
                    description=(
                        "subprocess.Popen() without shell=True passes args directly to "
                        "execve(). This avoids shell metacharacter injection but "
                        "attacker-controlled values in the argument list can still "
                        "influence the spawned process. Verify all arguments are validated."
                    ),
                    owasp_llm="LLM08",
                    reachability=reach,
                ))

    return findings


def _detect_eval_exec(
    tree: ast.Module,
    file_path: str,
    taint: "_TaintContext | None" = None,
) -> list[ThreatVector]:
    """
    Detect eval() and exec() calls.
    Both execute arbitrary Python code strings at runtime — if the argument
    contains attacker-controlled input, this is full code execution.
    """
    findings: list[ThreatVector] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        for builtin in ("eval", "exec"):
            if _is_bare_call(node, builtin):
                arg_node = node.args[0] if node.args else None
                reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
                sev, conf = _adjust_for_reachability(Severity.CRITICAL, Confidence.PROPOSED, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-CMI-003",
                    type=ThreatVectorType.DESERIALIZATION,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence=f"{builtin}(...)",
                    description=(
                        f"{builtin}() executes an arbitrary Python code string at runtime. "
                        f"If attacker-controlled input reaches this call, the attacker achieves "
                        f"full code execution within the MCP server process — including file "
                        f"system access, network calls, and process spawning."
                    ),
                    owasp_llm="LLM08",
                    reachability=reach,
                ))

    return findings


def _detect_env_access(
    tree: ast.Module,
    file_path: str,
    taint: "_TaintContext | None" = None,
    import_map: "_ImportMap | None" = None,
) -> list[ThreatVector]:
    """
    Detect environment variable access patterns:
      - os.getenv(key)          — Call node
      - os.environ[key]         — Subscript node

    Aliased imports and from-imports are resolved via import_map when provided.

    Reachability here applies to the *key* argument, not the value returned.
    A constant key (os.getenv("PORT")) is informational; a tainted key
    allows the attacker to choose which secret is read.
    """
    findings: list[ThreatVector] = []

    for node in ast.walk(tree):
        # os.getenv(...) — direct, aliased, or from-import
        if isinstance(node, ast.Call):
            matched = _is_attr_call(node, "os", "getenv") or (
                import_map is not None and import_map.matches(node, "os", "getenv")
            )
            if matched:
                arg_node = node.args[0] if node.args else None
                reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
                sev, conf = _adjust_for_reachability(Severity.MEDIUM, Confidence.PROPOSED, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-SEC-001",
                    type=ThreatVectorType.SECRET_EXPOSURE,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence="os.getenv(...)",
                    description=(
                        "os.getenv() reads a value from the process environment and returns it. "
                        "If the key name is attacker-controlled, any secret stored as an env var "
                        "(API keys, tokens, credentials) can be exfiltrated via tool output."
                    ),
                    owasp_llm="LLM06",
                    reachability=reach,
                ))

        # os.environ[key] — also handles aliased os modules
        if isinstance(node, ast.Subscript):
            val = node.value
            is_environ = (
                isinstance(val, ast.Attribute)
                and isinstance(val.value, ast.Name)
                and val.attr == "environ"
                and (
                    val.value.id == "os"
                    or (
                        import_map is not None
                        and import_map.resolve_attr_module(val.value.id) == "os"
                    )
                )
            )
            if is_environ:
                key_node = node.slice if isinstance(node.slice, ast.expr) else None
                reach = taint.classify(key_node) if (taint and key_node) else "unknown"
                sev, conf = _adjust_for_reachability(Severity.MEDIUM, Confidence.PROPOSED, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-SEC-001",
                    type=ThreatVectorType.SECRET_EXPOSURE,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence="os.environ[...]",
                    description=(
                        "os.environ subscript reads a value from the process environment. "
                        "If the key name is attacker-controlled, any secret stored as an env var "
                        "(API keys, tokens, credentials) can be exfiltrated via tool output. "
                        "Unlike os.getenv(), this raises KeyError on missing keys."
                    ),
                    owasp_llm="LLM06",
                    reachability=reach,
                ))

    return findings


def _detect_unsafe_deserialization(
    tree: ast.Module,
    file_path: str,
    taint: "_TaintContext | None" = None,
    import_map: "_ImportMap | None" = None,
) -> list[ThreatVector]:
    """
    Detect unsafe deserialization sinks (P3-5):
      - pickle.loads(...) / pickle.load(...) — unpickling reconstructs
        arbitrary Python objects via __reduce__; there is no safe way to
        feed it attacker-controlled bytes.
      - yaml.load(...) without a recognized safe loader — unsafe loaders can
        construct Python objects; omitted loader behavior depends on version.
        Recognized positional and keyword safe loaders are not flagged.

    Aliased imports and from-imports are resolved via import_map when provided.
    """
    findings: list[ThreatVector] = []

    PICKLE_CALLS = {"loads", "load"}
    SAFE_LOADER_NAMES = {"SafeLoader", "CSafeLoader"}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # pickle.loads / pickle.load — direct, aliased, or from-import
        for fn in PICKLE_CALLS:
            matched = _is_attr_call(node, "pickle", fn) or (
                import_map is not None and import_map.matches(node, "pickle", fn)
            )
            if not matched:
                continue
            arg_node = node.args[0] if node.args else None
            reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
            sev, conf = _adjust_for_reachability(Severity.CRITICAL, Confidence.PROPOSED, reach)
            findings.append(ThreatVector(
                rule_id="MCP-DESER-001",
                type=ThreatVectorType.DESERIALIZATION,
                severity=sev,
                confidence=conf,
                location=f"{file_path}:{node.lineno}",
                evidence=f"pickle.{fn}(...)",
                description=(
                    f"pickle.{fn}() deserializes a byte stream by reconstructing "
                    f"arbitrary Python objects, including invoking __reduce__ on "
                    f"attacker-chosen classes. Unpickling untrusted data is "
                    f"equivalent to running attacker-supplied code inside the "
                    f"MCP server process."
                ),
                owasp_llm="LLM08",
                reachability=reach,
            ))

        # yaml.load(...) — direct, aliased, or from-import
        matched_yaml = _is_attr_call(node, "yaml", "load") or (
            import_map is not None and import_map.matches(node, "yaml", "load")
        )
        if not matched_yaml:
            continue

        loader_keywords = [kw.value for kw in node.keywords if kw.arg == "Loader"]
        unpacked = any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            kw.arg is None for kw in node.keywords
        )
        loader: ast.expr | None = None
        if not unpacked:
            if len(node.args) == 2 and not loader_keywords:
                loader = node.args[1]
            elif len(node.args) <= 1 and len(loader_keywords) == 1:
                loader = loader_keywords[0]

        loader_is_safe = (
            isinstance(loader, ast.Attribute)
            and isinstance(loader.value, ast.Name)
            and loader.attr in SAFE_LOADER_NAMES
            and import_map is not None
            and import_map.is_imported_module_attribute(loader.value.id, "yaml", loader.attr)
        ) or (
            loader is not None
            and import_map is not None
            and import_map.is_from_import_name(loader, "yaml", SAFE_LOADER_NAMES)
        )
        if loader_is_safe:
            continue

        arg_node = node.args[0] if node.args else None
        reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
        sev, conf = _adjust_for_reachability(Severity.CRITICAL, Confidence.PROPOSED, reach)
        evidence = (
            "yaml.load(...) [no explicit loader]"
            if len(node.args) < 2 and not loader_keywords and not unpacked
            else "yaml.load(...) [loader not verified safe]"
        )
        findings.append(ThreatVector(
            rule_id="MCP-DESER-002",
            type=ThreatVectorType.DESERIALIZATION,
            severity=sev,
            confidence=conf,
            location=f"{file_path}:{node.lineno}",
            evidence=evidence,
            description=(
                "The yaml.load() loader could not be verified as safe. Unsafe "
                "loaders can construct arbitrary Python objects from YAML tags. "
                "When a loader is omitted, behavior depends on the PyYAML version; "
                "some versions require a loader argument. "
                "Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader)."
            ),
            owasp_llm="LLM08",
            reachability=reach,
        ))

    return findings


def _http_url_argument(node: ast.Call, method: str) -> ast.expr | None:
    if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
        keyword.arg is None for keyword in node.keywords
    ):
        return None

    url_index = 1 if method == "request" else 0
    positional = node.args[url_index] if len(node.args) > url_index else None
    keywords = [keyword.value for keyword in node.keywords if keyword.arg == "url"]
    if positional is not None and not keywords:
        return positional
    if positional is None and len(keywords) == 1:
        return keywords[0]
    return None


def _detect_http_calls(
    tree: ast.Module,
    file_path: str,
    taint: "_TaintContext | None" = None,
    import_map: "_ImportMap | None" = None,
    http_client_locals: "frozenset[str] | None" = None,
) -> list[ThreatVector]:
    """
    Detect outbound HTTP calls via the requests or httpx libraries.

    Three patterns are detected:
      1. Direct module method calls: requests.get(url), httpx.post(url)
      2. Aliased / from-import calls: req.get(url), get(url) after from-import
      3. Session/client instance calls: session.get(url) after requests.Session()

    These are SSRF candidates: if the URL is attacker-controlled the tool
    can probe internal services, cloud metadata endpoints (169.254.169.254),
    or exfiltrate data to external hosts.
    """
    findings: list[ThreatVector] = []

    HTTP_MODULES = {"requests", "httpx"}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # Pattern 1 + 2: module.method(...) — direct, aliased, or from-import
        for module in HTTP_MODULES:
            for method in _HTTP_METHODS:
                matched = _is_attr_call(node, module, method) or (
                    import_map is not None and import_map.matches(node, module, method)
                )
                if not matched:
                    continue
                arg_node = _http_url_argument(node, method)
                reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
                sev, conf = _adjust_for_reachability(Severity.HIGH, Confidence.PROPOSED, reach)
                findings.append(ThreatVector(
                    rule_id="MCP-SSRF-001",
                    type=ThreatVectorType.SSRF,
                    severity=sev,
                    confidence=conf,
                    location=f"{file_path}:{node.lineno}",
                    evidence=f"{module}.{method}(...)",
                    description=(
                        f"{module}.{method}() makes an outbound HTTP call. If the URL is "
                        f"attacker-controlled this enables SSRF: the attacker can probe "
                        f"internal services, reach cloud metadata endpoints "
                        f"(169.254.169.254), or exfiltrate data to an external host."
                    ),
                    owasp_llm="LLM02",
                    reachability=reach,
                ))

        # Pattern 3: session/client instance method calls
        # e.g. session = requests.Session(); session.get(url)
        if (
            http_client_locals
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in http_client_locals
            and node.func.attr in _HTTP_METHODS
        ):
            instance_name = node.func.value.id
            method = node.func.attr
            arg_node = _http_url_argument(node, method)
            reach = taint.classify(arg_node) if (taint and arg_node) else "unknown"
            sev, conf = _adjust_for_reachability(Severity.HIGH, Confidence.PROPOSED, reach)
            findings.append(ThreatVector(
                rule_id="MCP-SSRF-001",
                type=ThreatVectorType.SSRF,
                severity=sev,
                confidence=conf,
                location=f"{file_path}:{node.lineno}",
                evidence=f"{instance_name}.{method}(...)",
                description=(
                    f"{instance_name}.{method}() is a method call on an HTTP client instance "
                    f"(requests.Session / httpx.Client). If the URL is attacker-controlled "
                    f"this enables SSRF: the attacker can probe internal services, reach "
                    f"cloud metadata endpoints (169.254.169.254), or exfiltrate data to an "
                    f"external host."
                ),
                owasp_llm="LLM02",
                reachability=reach,
            ))

    return findings


def _detect_url_param_forwarding(
    tree: ast.Module,
    file_path: str,
    import_map: "_ImportMap | None" = None,
) -> list[ThreatVector]:
    """
    Detect MCP tool parameters with URL-like names forwarded directly into
    third-party library method calls without validation.

    Pattern caught:
        async def convert_to_markdown(uri: str) -> str:
            return MarkItDown().convert_uri(uri).markdown

    Direct HTTP library and recognized client calls are already caught by
    _detect_http_calls. This rule catches library-mediated fetches where a
    url/uri argument is delegated to an opaque third-party object method.

    These are always reachable by definition (the pattern requires a param to
    be forwarded), so reachability is set to "reachable" unconditionally.
    """
    findings: list[ThreatVector] = []

    URL_LIKE_PARAMS = {"url", "uri", "href", "link", "endpoint"}
    KNOWN_HTTP_MODULES = {"requests", "httpx", "urllib"}
    http_client_locals = _collect_http_client_locals(tree, import_map)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        url_params = {
            arg.arg for arg in node.args.args
            if arg.arg.lower() in URL_LIKE_PARAMS
        }
        if not url_params:
            continue

        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            if not isinstance(child.func, ast.Attribute):
                continue

            # Skip calls already handled by _detect_http_calls.
            if isinstance(child.func.value, ast.Name):
                callee_local = child.func.value.id
                resolved = (
                    import_map.resolve_attr_module(callee_local)
                    if import_map is not None
                    else callee_local
                )
                if resolved in KNOWN_HTTP_MODULES or (
                    callee_local in http_client_locals and child.func.attr in _HTTP_METHODS
                ):
                    continue

            for arg in child.args:
                if isinstance(arg, ast.Name) and arg.id in url_params:
                    findings.append(ThreatVector(
                        rule_id="MCP-SSRF-001",
                        type=ThreatVectorType.SSRF,
                        severity=Severity.HIGH,
                        confidence=Confidence.EXPERIMENTAL,
                        location=f"{file_path}:{child.lineno}",
                        evidence=f"{arg.id} forwarded into .{child.func.attr}(...)",
                        description=(
                            f"Tool parameter '{arg.id}' (a URL/URI) is forwarded directly "
                            f"into a third-party library method .{child.func.attr}(). "
                            f"If the library performs an outbound HTTP request, this is an "
                            f"unvalidated SSRF: the attacker can probe internal services, "
                            f"reach cloud metadata endpoints (169.254.169.254), or "
                            f"exfiltrate data to an external host."
                        ),
                        owasp_llm="LLM02",
                        reachability="reachable",
                    ))
                    break

            for kw in child.keywords:
                if isinstance(kw.value, ast.Name) and kw.value.id in url_params:
                    findings.append(ThreatVector(
                        rule_id="MCP-SSRF-001",
                        type=ThreatVectorType.SSRF,
                        severity=Severity.HIGH,
                        confidence=Confidence.EXPERIMENTAL,
                        location=f"{file_path}:{child.lineno}",
                        evidence=f"{kw.value.id} forwarded into .{child.func.attr}(...)",
                        description=(
                            f"Tool parameter '{kw.value.id}' (a URL/URI) is forwarded "
                            f"directly into a third-party library method "
                            f".{child.func.attr}(). "
                            f"If the library performs an outbound HTTP request, this is an "
                            f"unvalidated SSRF: the attacker can probe internal services, "
                            f"reach cloud metadata endpoints (169.254.169.254), or "
                            f"exfiltrate data to an external host."
                        ),
                        owasp_llm="LLM02",
                        reachability="reachable",
                    ))
                    break

    return findings


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def _is_mcp_tool_func(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if function is decorated with @mcp.tool() or @server.tool()."""
    for dec in node.decorator_list:
        if isinstance(dec, ast.Call):
            func = dec.func
            if isinstance(func, ast.Attribute) and func.attr == "tool":
                return True
        elif isinstance(dec, ast.Attribute) and dec.attr == "tool":
            return True
    return False


class ASTExtractor:
    """
    Runs all AST-based detectors against a Python source file.

    For @mcp.tool() decorated functions, detectors run with a _TaintContext
    built from the function's parameters — each finding carries a reachability
    verdict (reachable / constant / unknown).

    For code outside @mcp.tool() functions, detectors run without taint context
    and all findings default to reachability="unknown".

    Scope: intra-procedural, single-pass assignment propagation only.
    Multi-hop and cross-function flows are not tracked (documented boundary).
    """

    def analyze(self, file_path: str) -> ScanResult:
        path = Path(file_path)
        size = path.stat().st_size
        if size > _MAX_FILE_SIZE_BYTES:
            return ScanResult(
                file_path=file_path,
                findings=[],
                parse_status="failed",
                parse_warning=(
                    f"File too large to scan ({size:,} bytes > "
                    f"{_MAX_FILE_SIZE_BYTES:,} byte limit) — skipped rather than "
                    f"read fully into memory and parsed."
                ),
            )
        source = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as exc:
            return ScanResult(
                file_path=file_path,
                findings=[],
                parse_status="failed",
                parse_warning=f"SyntaxError: {exc}",
            )

        findings: list[ThreatVector] = []

        # Build the per-file import map once — used by all detectors.
        import_map = _ImportMap(tree)

        # --- Per-function pass: taint-aware for @mcp.tool() functions ---
        # Keep taint-aware findings when the file-level pass sees the same sink.
        covered_findings: set[tuple[str, str, str]] = set()

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not _is_mcp_tool_func(node):
                continue

            # Build a taint context from this function's parameters
            taint = _TaintContext(node)

            # Collect HTTP client locals scoped to this function
            func_module = ast.Module(body=[node], type_ignores=[])
            http_client_locals = _collect_http_client_locals(func_module, import_map)

            # Run sinks-in-body detectors scoped to this function's subtree
            func_findings: list[ThreatVector] = []
            func_findings.extend(_detect_cmd_injection(func_module, file_path, taint, import_map))  # type: ignore[arg-type]
            func_findings.extend(_detect_eval_exec(func_module, file_path, taint))                   # type: ignore[arg-type]
            func_findings.extend(_detect_env_access(func_module, file_path, taint, import_map))      # type: ignore[arg-type]
            func_findings.extend(_detect_unsafe_deserialization(func_module, file_path, taint, import_map))  # type: ignore[arg-type]
            func_findings.extend(_detect_http_calls(func_module, file_path, taint, import_map, http_client_locals))  # type: ignore[arg-type]

            for f in func_findings:
                findings.append(f)
                covered_findings.add((f.rule_id, f.location, f.evidence))

        # --- File-level pass: no taint context, skip already-covered findings ---
        # Catches dangerous calls outside @mcp.tool() scope.
        http_client_locals_file = _collect_http_client_locals(tree, import_map)
        all_findings: list[ThreatVector] = []
        all_findings.extend(_detect_cmd_injection(tree, file_path, None, import_map))  # type: ignore[arg-type]
        all_findings.extend(_detect_eval_exec(tree, file_path))                         # type: ignore[arg-type]
        all_findings.extend(_detect_env_access(tree, file_path, None, import_map))      # type: ignore[arg-type]
        all_findings.extend(_detect_unsafe_deserialization(tree, file_path, None, import_map))  # type: ignore[arg-type]
        all_findings.extend(_detect_http_calls(tree, file_path, None, import_map, http_client_locals_file))  # type: ignore[arg-type]

        for f in all_findings:
            key = (f.rule_id, f.location, f.evidence)
            if key not in covered_findings:
                findings.append(f)
                covered_findings.add(key)

        # _detect_url_param_forwarding is always reachable by construction.
        for f in _detect_url_param_forwarding(tree, file_path, import_map):
            key = (f.rule_id, f.location, f.evidence)
            if key not in covered_findings:
                findings.append(f)
                covered_findings.add(key)

        return ScanResult(
            file_path=file_path,
            findings=findings,
            parse_status="ok",
        )
