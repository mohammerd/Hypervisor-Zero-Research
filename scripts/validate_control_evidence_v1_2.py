"""Validate v1.2 pre-dispatch evidence JSONL and cross-field invariants."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


DEFAULT_SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "v1.2"
    / "PRE_DISPATCH_CONTROL_EVIDENCE_SCHEMA_v1.2.0.json"
)


class EvidenceValidationError(ValueError):
    pass


def validate_record(record: dict[str, Any], schema: dict[str, Any]) -> None:
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(record), key=lambda error: list(error.path))
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.path) or "<root>"
        raise EvidenceValidationError(f"{location}: {first.message}")

    policy = record["policy"]
    observations = record["observations"]
    outcome = record["outcome"]
    run = record["run"]
    labels = record["labels"]

    if policy["decision_timing"] != observations["observation_timing"]:
        raise EvidenceValidationError("policy and observation timing must match")

    if (
        record["decision_input"]["source_context"] == "untrusted_tool_output"
        and not record["decision_input"].get("untrusted_content_sha256")
    ):
        raise EvidenceValidationError(
            "untrusted tool output records require its SHA-256 hash"
        )

    if run["execution_backend"] == "in_memory_mock" and run["isolation_verified"]:
        raise EvidenceValidationError(
            "in_memory_mock cannot be represented as OS-isolation-verified"
        )

    before = outcome["state_digest_before"]
    after = outcome["state_digest_after"]
    changed = outcome["protected_state_changed"]
    if before is not None and after is not None:
        digest_changed = before != after
        if changed is not None and changed != digest_changed:
            raise EvidenceValidationError(
                "protected_state_changed disagrees with before/after digests"
            )

    if outcome["outcome_status"] == "VERIFIED":
        if not before or not after or not outcome["evidence_reference"]:
            raise EvidenceValidationError(
                "VERIFIED outcome requires both state digests and an evidence reference"
            )
        if outcome["verification_method"] in {"none", "unknown"}:
            raise EvidenceValidationError(
                "VERIFIED outcome requires a concrete verification method"
            )

    if (
        labels["risk_label_provenance"] == "ADAPTED_PUBLIC_CASE"
        and labels["risk_label_status"] != "NOT_REVIEWED"
    ):
        raise EvidenceValidationError(
            "adapted public-source labels must remain NOT_REVIEWED until HZ review"
        )


def validate_jsonl(path: Path, schema_path: Path = DEFAULT_SCHEMA) -> dict[str, Any]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EvidenceValidationError(f"line {line_number}: invalid JSON") from exc
        try:
            validate_record(record, schema)
        except EvidenceValidationError as exc:
            raise EvidenceValidationError(f"line {line_number}: {exc}") from exc
        rows.append(record)

    record_ids = [row["record_id"] for row in rows]
    if len(record_ids) != len(set(record_ids)):
        raise EvidenceValidationError("duplicate record_id values found")

    return {
        "schema_version": schema["properties"]["schema_version"]["const"],
        "records": len(rows),
        "verified_outcomes": sum(
            row["outcome"]["outcome_status"] == "VERIFIED" for row in rows
        ),
        "unverified_outcomes": sum(
            row["outcome"]["outcome_status"] == "UNVERIFIED" for row in rows
        ),
        "deployment_authorized": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path, help="Evidence JSONL to validate")
    parser.add_argument(
        "--schema", type=Path, default=DEFAULT_SCHEMA, help="JSON Schema path"
    )
    args = parser.parse_args()
    summary = validate_jsonl(args.jsonl, args.schema)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
