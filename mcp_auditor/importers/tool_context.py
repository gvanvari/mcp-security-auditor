"""Optional, bounded local context for imported finding locations."""

from __future__ import annotations

import os
import stat
from contextlib import ExitStack
from typing import Literal

from mcp_auditor.extractors.entry_points import EntryPointExtractor, ToolEntryPoint
from mcp_auditor.importers.sarif import ImportedScan, SARIFImportError, ToolContext, _relative_uri

MAX_CONTEXT_FILES = 128
MAX_SOURCE_BYTES = 5 * 1024 * 1024


class ContextUnavailableError(ValueError):
    """Local source context cannot be obtained safely."""


def _read_source(root: str, uri: str) -> str:
    if os.open not in os.supports_dir_fd or not all(
        hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")
    ):
        raise ContextUnavailableError("Safe local source access is unavailable on this platform.")

    path = _relative_uri(uri)
    parts = [part for part in path.split("/") if part and part != "."]
    if not parts or path.split("/")[-1] in ("", ".") or not parts[-1].endswith(".py"):
        raise ContextUnavailableError("Only Python source files are supported.")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        current = os.open(root, directory_flags)
        stack.callback(os.close, current)
        for component in parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            stack.callback(os.close, current)
        source_fd = os.open(parts[-1], file_flags, dir_fd=current)
        stack.callback(os.close, source_fd)
        if not stat.S_ISREG(os.fstat(source_fd).st_mode):
            raise ContextUnavailableError("Source location is not a regular file.")
        data = bytearray()
        while len(data) <= MAX_SOURCE_BYTES:
            chunk = os.read(source_fd, min(65536, MAX_SOURCE_BYTES + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > MAX_SOURCE_BYTES:
            raise ContextUnavailableError("Source file exceeds the context size limit.")
    return data.decode("utf-8")


def attach_tool_context(report: ImportedScan, root: str) -> ImportedScan:
    """Associate imported locations with candidate tool spans, without executing source."""
    cache: dict[str, tuple[list[ToolEntryPoint] | None, str | None]] = {}
    findings = []
    for finding in report.findings:
        location = finding.location
        if location is None or location.line is None:
            context = ToolContext(status="unavailable", message="No source location and line.")
        else:
            if location.uri not in cache and len(cache) < MAX_CONTEXT_FILES:
                try:
                    source = _read_source(root, location.uri)
                    entries = EntryPointExtractor().extract_source(source, location.uri)
                except (SARIFImportError, ContextUnavailableError) as exc:
                    cache[location.uri] = (None, str(exc))
                except (OSError, UnicodeError, SyntaxError):
                    cache[location.uri] = (None, "Source file could not be read or parsed safely.")
                else:
                    cache[location.uri] = (entries, None)
            entries, message = cache.get(
                location.uri, (None, "Context file limit exceeded.")
            )
            if entries is None:
                context = ToolContext(status="unavailable", message=message)
            else:
                candidates = [entry for entry in entries if entry.contains_line(location.line)]
                status: Literal["ambiguous", "matched", "no-match"] = (
                    "ambiguous" if len(candidates) > 1 else "matched" if candidates else "no-match"
                )
                context = ToolContext(status=status, candidates=candidates)
        findings.append(finding.model_copy(update={"context": context}))
    return report.model_copy(update={"findings": findings})
