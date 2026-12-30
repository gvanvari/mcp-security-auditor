"""Parse a bounded SARIF profile without accessing referenced resources."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, Field

from mcp_auditor.extractors.entry_points import ToolEntryPoint

MAX_SARIF_BYTES = 5 * 1024 * 1024


class SARIFImportError(ValueError):
    """A malformed or unsupported SARIF document."""


class ImportedProducer(BaseModel):
    name: str
    version: str | None
    execution_successful: bool | None


class ImportedLocation(BaseModel):
    uri: str
    line: int | None


class ProducerSuppression(BaseModel):
    kind: str
    status: str | None
    justification: str | None


class ToolContext(BaseModel):
    basis: Literal["line-containment"] = "line-containment"
    status: Literal["matched", "ambiguous", "no-match", "unavailable"]
    candidates: list[ToolEntryPoint] = Field(default_factory=list)
    message: str | None = None


class ImportedFinding(BaseModel):
    rule_id: str
    message: str
    original_level: str | None
    normalized_severity: None = None
    location: ImportedLocation | None
    producer_suppressions: list[ProducerSuppression]
    suppressed: Literal[False] = False
    context: ToolContext | None = None


class ImportedScan(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    status: Literal["unverified"] = "unverified"
    producer: ImportedProducer
    notifications: list[str] = Field(default_factory=list)
    findings: list[ImportedFinding]


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SARIFImportError(f"{label} must be an object.")
    return value


def _array(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise SARIFImportError(f"{label} must be an array.")
    return value


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise SARIFImportError(f"{label} must be a nonempty string.")
    return value


def _optional_text(value: Any, label: str) -> str | None:
    return None if value is None else _text(value, label)


def _message(value: Any) -> str:
    return _text(_object(value, "message").get("text"), "message.text")


def _relative_uri(uri: str) -> str:
    if re.search(r"%(?![0-9a-fA-F]{2})", uri) or any(
        ord(char) < 32 or ord(char) == 127 for char in uri
    ):
        raise SARIFImportError("Invalid location URI.")
    try:
        parsed = urlsplit(uri)
        decoded = unquote(parsed.path, errors="strict")
    except (ValueError, UnicodeError) as exc:
        raise SARIFImportError("Invalid location URI.") from exc
    if (
        parsed.scheme or parsed.netloc or parsed.query or parsed.fragment
        or decoded.startswith("/") or "\\" in decoded
        or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        or any(part == ".." for part in decoded.split("/"))
        or not decoded
    ):
        raise SARIFImportError("Only relative, non-traversing location URIs are supported.")
    return decoded


def _location(value: Any) -> ImportedLocation | None:
    locations = _array(value, "locations")
    if not locations:
        return None
    if len(locations) != 1:
        raise SARIFImportError("Only one physical location per result is supported.")
    location = _object(locations[0], "location")
    if "logicalLocations" in location:
        raise SARIFImportError("Logical locations are not supported.")
    physical = _object(location.get("physicalLocation"), "physicalLocation")
    artifact = _object(physical.get("artifactLocation"), "artifactLocation")
    if "uriBaseId" in artifact or "index" in artifact:
        raise SARIFImportError("URI bases and artifact indexes are not supported.")
    uri = _text(artifact.get("uri"), "artifactLocation.uri")
    _relative_uri(uri)
    line = None
    if "region" in physical:
        region = _object(physical["region"], "region")
        if set(region) - {"startLine"}:
            raise SARIFImportError("Only startLine regions are supported.")
        if "startLine" in region:
            line = region["startLine"]
            if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                raise SARIFImportError("startLine must be a positive integer.")
    return ImportedLocation(uri=uri, line=line)


def _suppressions(value: Any) -> list[ProducerSuppression]:
    suppressions = []
    for item in _array(value, "suppressions"):
        suppression = _object(item, "suppression")
        suppressions.append(ProducerSuppression(
            kind=_text(suppression.get("kind"), "suppression.kind"),
            status=_optional_text(suppression.get("status"), "suppression.status"),
            justification=_optional_text(suppression.get("justification"), "suppression.justification"),
        ))
    return suppressions


def _finding(value: Any) -> ImportedFinding:
    result = _object(value, "result")
    unsupported = {"ruleIndex", "rule", "codeFlows", "stacks", "relatedLocations", "fixes", "attachments"}
    if unsupported.intersection(result) or result.get("kind", "fail") != "fail":
        raise SARIFImportError("Unsupported result structure.")
    return ImportedFinding(
        rule_id=_text(result.get("ruleId"), "result.ruleId"),
        message=_message(result.get("message")),
        original_level=_optional_text(result.get("level"), "result.level"),
        location=_location(result["locations"]) if "locations" in result else None,
        producer_suppressions=_suppressions(result.get("suppressions", [])),
    )


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise SARIFImportError("Duplicate JSON object key.")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise SARIFImportError("Non-finite JSON numbers are not supported.")


def _json_integer(value: str) -> int:
    if len(value) > 128:
        raise SARIFImportError("JSON integer exceeds the supported size.")
    return int(value)


def _json_float(value: str) -> float:
    if len(value) > 128:
        raise SARIFImportError("JSON number exceeds the supported size.")
    number = float(value)
    if not math.isfinite(number):
        raise SARIFImportError("Non-finite JSON numbers are not supported.")
    return number


def parse_sarif(content: str) -> ImportedScan:
    """Parse the documented SARIF profile; producer completion stays unverified."""
    try:
        size = len(content.encode("utf-8"))
    except UnicodeError as exc:
        raise SARIFImportError("SARIF input must be valid UTF-8.") from exc
    if size > MAX_SARIF_BYTES:
        raise SARIFImportError("SARIF input exceeds the size limit.")
    try:
        document = _object(
            json.loads(
                content,
                object_pairs_hook=_unique_pairs,
                parse_constant=_invalid_constant,
                parse_int=_json_integer,
                parse_float=_json_float,
            ),
            "SARIF document",
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise SARIFImportError("Invalid SARIF JSON.") from exc
    if document.get("version") != "2.1.0":
        raise SARIFImportError("Only SARIF 2.1.0 is supported.")
    runs = _array(document.get("runs"), "runs")
    if len(runs) != 1:
        raise SARIFImportError("Exactly one SARIF run is supported.")
    run = _object(runs[0], "run")
    tool = _object(run.get("tool"), "tool")
    if tool.get("extensions"):
        raise SARIFImportError("Tool extensions are not supported.")
    driver = _object(tool.get("driver"), "tool.driver")
    execution_successful = None
    notifications: list[str] = []
    invocations = _array(run.get("invocations", []), "invocations")
    if len(invocations) > 1:
        raise SARIFImportError("Multiple invocations are not supported.")
    if invocations:
        invocation = _object(invocations[0], "invocation")
        execution_successful = invocation.get("executionSuccessful")
        if execution_successful is not None and not isinstance(execution_successful, bool):
            raise SARIFImportError("executionSuccessful must be a boolean.")
        if invocation.get("toolConfigurationNotifications"):
            raise SARIFImportError("Configuration notifications are not supported.")
        for item in _array(invocation.get("toolExecutionNotifications", []), "notifications"):
            notification = _object(item, "notification")
            if "exception" in notification:
                raise SARIFImportError("Notification exceptions are not supported.")
            notifications.append(_message(notification.get("message")))
    return ImportedScan(
        producer=ImportedProducer(
            name=_text(driver.get("name"), "tool.driver.name"),
            version=_optional_text(driver.get("version"), "tool.driver.version"),
            execution_successful=execution_successful,
        ),
        notifications=notifications,
        findings=[_finding(result) for result in _array(run.get("results", []), "results")],
    )


def import_sarif_file(path: str) -> ImportedScan:
    """Read one bounded report; referenced locations are never opened."""
    try:
        with Path(path).open("rb") as stream:
            content = stream.read(MAX_SARIF_BYTES + 1)
    except OSError as exc:
        raise SARIFImportError(f"Could not read SARIF file ({type(exc).__name__}).") from exc
    if len(content) > MAX_SARIF_BYTES:
        raise SARIFImportError("SARIF input exceeds the size limit.")
    try:
        text = content.decode("utf-8")
    except UnicodeError as exc:
        raise SARIFImportError("SARIF input must be valid UTF-8.") from exc
    return parse_sarif(text)
