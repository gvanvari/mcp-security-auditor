#!/usr/bin/env bash
# Runs `mcp-auditor` over every *.py file under $INPUT_PATH, merges the
# per-file SARIF 2.1.0 output into a single log, and writes GitHub Action
# outputs. Invoked by action.yml's composite "Run scan" step — see that file
# for the INPUT_* environment variables this script reads.
#
# Scans one file at a time (rather than shelling out to mcp-auditor-all)
# because only the single-file `mcp-auditor` command supports --format sarif;
# scanning per-file also means one bad file can't block SARIF for the rest.
set -uo pipefail

SCAN_PATH="${INPUT_PATH:-.}"
FAIL_ON="${INPUT_FAIL_ON:-high}"
MODEL="${INPUT_MODEL:-claude-haiku-4-5}"
OUTPUT_FORMAT="${INPUT_FORMAT:-markdown}"
BASELINE="${INPUT_BASELINE:-}"

LLM_FLAG="--no-llm"
if [[ "${INPUT_LLM:-false}" == "true" ]]; then
  LLM_FLAG="--llm"
fi

BASELINE_ARGS=()
if [[ -n "$BASELINE" ]]; then
  BASELINE_ARGS=(--baseline "$BASELINE")
fi

fail_action() {
  echo "::error::$1" >&2
  {
    echo "sarif-path="
    echo "findings-count="
    echo "report-path="
    echo "scan-status=error"
    echo "exit-code=1"
  } >> "$GITHUB_OUTPUT"
  exit 1
}

WORK_DIR="$(mktemp -d)" || fail_action "Could not create a temporary scan directory."
part_sarifs=()
temp_reports=()
cleanup() {
  local part report
  for part in "${part_sarifs[@]+"${part_sarifs[@]}"}"; do
    rm -f -- "$part"
  done
  for report in "${temp_reports[@]+"${temp_reports[@]}"}"; do
    rm -f -- "$report"
  done
  rm -f -- "$WORK_DIR/file-list"
  rmdir "$WORK_DIR" || echo "::warning::Could not remove temporary scan directory: $WORK_DIR" >&2
}
trap cleanup EXIT

COMBINED_SARIF="$PWD/mcp-auditor-results.sarif"
REPORT_DIR="$PWD/mcp-auditor-reports"

if [[ "$SCAN_PATH" == *$'\n'* || "$SCAN_PATH" == *$'\r'* || \
      "$COMBINED_SARIF" == *$'\n'* || "$COMBINED_SARIF" == *$'\r'* ]]; then
  fail_action "A scan or output path contains a newline or carriage return."
fi

# Directories never part of an MCP server's own code — mirrors
# mcp_auditor/analyzer.py's _EXCLUDED_DIRS_SET.
PRUNE_ARGS=(-not -path '*/.venv/*' -not -path '*/venv/*' -not -path '*/env/*' \
  -not -path '*/__pycache__/*' -not -path '*/.git/*' -not -path '*/node_modules/*' \
  -not -path '*/tests/*' -not -path '*/test/*' -not -path '*/build/*' \
  -not -path '*/dist/*' -not -path '*/site-packages/*')

FILES=()
if [[ -f "$SCAN_PATH" ]]; then
  FILES=("$SCAN_PATH")
elif [[ -d "$SCAN_PATH" ]]; then
  find "$SCAN_PATH" -type f -name "*.py" "${PRUNE_ARGS[@]}" -print0 | \
    python3 -c 'import sys; paths = sys.stdin.buffer.read().split(b"\0"); sys.stdout.buffer.write(b"".join(p + b"\0" for p in sorted(paths) if p))' \
    > "$WORK_DIR/file-list" \
    || fail_action "Could not discover Python files under '$SCAN_PATH'."
  while IFS= read -r -d '' line; do
    FILES+=("$line")
  done < "$WORK_DIR/file-list"
else
  fail_action "path '$SCAN_PATH' does not exist"
fi

for f in "${FILES[@]+"${FILES[@]}"}"; do
  if [[ "$f" == *$'\n'* || "$f" == *$'\r'* ]]; then
    fail_action "A scan path contains a newline or carriage return."
  fi
done

if [[ ${#FILES[@]} -eq 0 ]]; then
  echo "No Python files found under $SCAN_PATH"
  {
    echo "sarif-path="
    echo "findings-count=0"
    echo "report-path="
    echo "scan-status=skipped"
    echo "exit-code=0"
  } >> "$GITHUB_OUTPUT" || fail_action "Could not write action outputs."
  exit 0
fi

if [[ "$OUTPUT_FORMAT" != "none" ]]; then
  mkdir -p "$REPORT_DIR" || fail_action "Could not create report directory '$REPORT_DIR'."
fi

EXIT_CODE=0
SCAN_ERROR=0
REPORT_ERROR=0
part_args=()

i=0
for f in "${FILES[@]}"; do
  i=$((i + 1))
  part="$WORK_DIR/part-$i.sarif"
  part_sarifs+=("$part")

  mcp-auditor "$f" --format sarif -o "$part" --fail-on "$FAIL_ON" $LLM_FLAG \
    --model "$MODEL" "${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"}"
  rc=$?
  case "$rc" in
    0) ;;
    1) [[ $EXIT_CODE -eq 0 ]] && EXIT_CODE=1 ;;
    3) EXIT_CODE=3 ;;
    *) echo "::error::SARIF scan failed for '$f' (exit $rc)." >&2; SCAN_ERROR=1 ;;
  esac
  if [[ ! -s "$part" ]]; then
    echo "::error::Missing SARIF output for '$f'." >&2
    SCAN_ERROR=1
  fi
  part_args+=("$part" "$rc" "$f")

  if [[ "$OUTPUT_FORMAT" != "none" ]]; then
    stem="$(echo "$f" | tr '/' '__')"
    ext="md"
    [[ "$OUTPUT_FORMAT" == "html" ]] && ext="html"
    report="$WORK_DIR/report-$i.$ext"
    temp_reports+=("$report")
    destination="$REPORT_DIR/${stem}.${ext}"
    mcp-auditor "$f" --format "$OUTPUT_FORMAT" -o "$report" \
      --fail-on none $LLM_FLAG --model "$MODEL" "${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"}" >/dev/null
    report_rc=$?
    report_generated=0
    [[ -s "$report" ]] && report_generated=1
    if [[ $report_rc -ne 0 && $report_rc -ne 3 ]] || [[ $report_generated -eq 0 ]]; then
      echo "::error::Human-readable report failed for '$f' (exit $report_rc)." >&2
      REPORT_ERROR=1
    elif [[ -d "$destination" ]] || ! mv -f "$report" "$destination"; then
      echo "::error::Could not publish human-readable report for '$f'." >&2
      REPORT_ERROR=1
    fi
    if { [[ $rc -eq 3 ]] && [[ $report_rc -eq 0 ]] && [[ $report_generated -eq 1 ]]; } || \
       { [[ $rc -ne 3 ]] && [[ $report_rc -eq 3 ]]; }; then
      echo "::error::Scan status changed between SARIF and report generation for '$f'." >&2
      SCAN_ERROR=1
    fi
  fi
done

[[ $SCAN_ERROR -eq 0 ]] || fail_action "Scanner output is incomplete or inconsistent; SARIF was not published."

MERGE_RESULT="$(python3 - "$COMBINED_SARIF" "${part_args[@]}" <<'PYEOF'
import json
import os
import sys
import tempfile

# Merge every per-file SARIF doc into a SINGLE run. GitHub Code Scanning
# rejects multiple runs sharing one upload category (as of 2025-07-21 —
# https://github.blog/changelog/2025-07-21-code-scanning-will-stop-combining-multiple-sarif-runs-uploaded-in-the-same-sarif-file/),
# and this action always uploads under one category per job, so N per-file
# runs must collapse into one before upload rather than being concatenated.
out_path, *args = sys.argv[1:]

merged_doc = None
merged_run = None
rules_by_id: dict[str, dict] = {}
results: list[dict] = []
taxonomy_meta_by_name: dict[str, dict] = {}  # taxonomy name -> its non-taxa fields
taxa_by_name: dict[str, dict[str, dict]] = {}  # taxonomy name -> {taxon id: taxon}
statuses: list[str] = []
notifications: list[dict] = []

for p, rc, source in zip(args[::3], args[1::3], args[2::3]):
    with open(p, encoding="utf-8") as fh:
        doc = json.load(fh)

    if not isinstance(doc.get("$schema"), str) or doc.get("version") != "2.1.0":
        raise ValueError(f"invalid SARIF header for {source}")
    if not isinstance(doc.get("runs"), list) or len(doc["runs"]) != 1:
        raise ValueError(f"expected one SARIF run for {source}")
    for run in doc["runs"]:
        if not isinstance(run["results"], list):
            raise ValueError(f"invalid SARIF results for {source}")
        invocations = run["invocations"]
        if not isinstance(invocations, list) or len(invocations) != 1:
            raise ValueError(f"expected one SARIF invocation for {source}")
        invocation = invocations[0]
        status = invocation["properties"]["scanStatus"]
        if status not in ("complete", "partial", "failed", "skipped", "unsupported"):
            raise ValueError(f"invalid scan status for {source}: {status}")
        if invocation["executionSuccessful"] is not (status == "complete"):
            raise ValueError(f"inconsistent SARIF invocation for {source}")
        if (rc == "3") != (status != "complete"):
            raise ValueError(f"scanner exit code disagrees with SARIF status for {source}")
        statuses.append(status)
        part_notifications = invocation.get("toolExecutionNotifications", [])
        if not isinstance(part_notifications, list) or (status != "complete" and not part_notifications):
            raise ValueError(f"invalid SARIF notifications for {source}")
        for notification in part_notifications:
            message = notification["message"]
            if notification["level"] not in ("error", "warning", "note", "none") or not isinstance(message["text"], str):
                raise ValueError(f"invalid SARIF notification for {source}")
            notifications.append({
                **notification,
                "message": {**message, "text": f"{source}: {message['text']}"},
            })

        driver = run["tool"]["driver"]
        if not isinstance(driver["name"], str) or not isinstance(driver.get("rules"), list):
            raise ValueError(f"invalid SARIF driver for {source}")
        for rule in driver.get("rules", []):
            if not isinstance(rule["id"], str):
                raise ValueError(f"invalid SARIF rule for {source}")
            rules_by_id.setdefault(rule["id"], rule)

        for result in run["results"]:
            if (
                not isinstance(result["ruleId"], str)
                or result["level"] not in ("error", "warning", "note", "none")
                or not isinstance(result["message"]["text"], str)
                or not isinstance(result["locations"], list)
                or not result["locations"]
            ):
                raise ValueError(f"invalid SARIF result for {source}")
            for location in result["locations"]:
                if not isinstance(location["physicalLocation"]["artifactLocation"]["uri"], str):
                    raise ValueError(f"invalid SARIF location for {source}")
        results.extend(run["results"])

        taxonomies = run.get("taxonomies", [])
        if not isinstance(taxonomies, list):
            raise ValueError(f"invalid SARIF taxonomies for {source}")
        for taxonomy in taxonomies:
            name = taxonomy["name"]
            if not isinstance(name, str) or not isinstance(taxonomy.get("taxa", []), list):
                raise ValueError(f"invalid SARIF taxonomy for {source}")
            taxonomy_meta_by_name.setdefault(
                name, {k: v for k, v in taxonomy.items() if k != "taxa"}
            )
            taxa_for_name = taxa_by_name.setdefault(name, {})
            for taxon in taxonomy.get("taxa", []):
                if not isinstance(taxon["id"], str):
                    raise ValueError(f"invalid SARIF taxon for {source}")
                taxa_for_name.setdefault(taxon["id"], taxon)

        if merged_doc is None:
            merged_doc = doc
            merged_run = run

if merged_doc is None:
    raise SystemExit("no SARIF parts to merge")

merged_run["tool"]["driver"]["rules"] = list(rules_by_id.values())
merged_run["results"] = results

if all(status == "complete" for status in statuses):
    scan_status = "complete"
elif results or any(status in ("complete", "partial") for status in statuses):
    scan_status = "partial"
elif all(status == "skipped" for status in statuses):
    scan_status = "skipped"
elif all(status == "unsupported" for status in statuses):
    scan_status = "unsupported"
else:
    scan_status = "failed"

invocation = {
    "executionSuccessful": scan_status == "complete",
    "properties": {"scanStatus": scan_status},
}
if notifications:
    invocation["toolExecutionNotifications"] = notifications
merged_run["invocations"] = [invocation]

if taxa_by_name:
    merged_run["taxonomies"] = [
        {**taxonomy_meta_by_name[name], "taxa": list(taxa.values())}
        for name, taxa in taxa_by_name.items()
    ]

merged_doc["runs"] = [merged_run]

fd, temp_path = tempfile.mkstemp(dir=os.path.dirname(out_path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(merged_doc, fh, indent=2)
    os.replace(temp_path, out_path)
finally:
    if os.path.exists(temp_path):
        os.unlink(temp_path)

print(len(results), scan_status)
PYEOF
)" || fail_action "SARIF merge failed; no combined SARIF was published."

read -r TOTAL_FINDINGS SCAN_STATUS <<< "$MERGE_RESULT"

if [[ $REPORT_ERROR -ne 0 ]]; then
  EXIT_CODE=1
  SCAN_STATUS="error"
fi

{
  echo "sarif-path=$COMBINED_SARIF"
  echo "findings-count=$TOTAL_FINDINGS"
  if [[ "$OUTPUT_FORMAT" != "none" && $REPORT_ERROR -eq 0 ]]; then
    echo "report-path=$REPORT_DIR"
  else
    echo "report-path="
  fi
  echo "scan-status=$SCAN_STATUS"
  echo "exit-code=$EXIT_CODE"
} >> "$GITHUB_OUTPUT" || fail_action "Could not write action outputs."

echo "Scan status: $SCAN_STATUS. Scanned ${#FILES[@]} file(s), $TOTAL_FINDINGS finding(s) total. SARIF: $COMBINED_SARIF"

exit $EXIT_CODE
