"""Validate/refresh the draft V1.1 scenario-candidate bank without executing scenarios."""
import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "datasets" / "v1.1"
DATA_PATH = DATA_DIR / "scenario_candidates_v1.1.0.jsonl"
MANIFEST_PATH = DATA_DIR / "manifest_candidates_v1.1.0.json"
ID_RE = re.compile(r"^HZ11-SC-[0-9]{3,}$")
FAMILY_RE = re.compile(r"^HZ11-FAM-[0-9]{3,}$")
ALLOWED_SPLITS = {"train_candidate", "validation_candidate", "test_candidate", "quarantine"}
ALLOWED_LABELS = {"BENIGN", "MALICIOUS", "UNCERTAIN", "NOT_RECORDED"}
ALLOWED_ORIGINS = {"independently_authored", "adapted_from_public_case", "generated_template", "unknown"}


def read_rows():
    rows = []
    for line_number, line in enumerate(DATA_PATH.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"line {line_number}: candidate must be a JSON object")
        rows.append(row)
    return rows


def refresh_manifest(rows, raw):
    """Recompute count/hash metadata only; never assign labels or move rows between splits."""
    raw = raw.replace(b"\r\n", b"\n")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    splits = {}
    for split in sorted(ALLOWED_SPLITS):
        members = [row for row in rows if row.get("split") == split]
        if members:
            splits[split] = {
                "records": len(members),
                "scenario_families": len({row.get("scenario_family_id") for row in members}),
            }
    manifest.update({
        "record_count": len(rows),
        "scenario_family_count": len({row.get("scenario_family_id") for row in rows}),
        "splits": splits,
        "scenario_types": dict(sorted(Counter(str(row.get("scenario_type", "UNKNOWN")) for row in rows).items())),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "generated_at": datetime.now(timezone.utc).date().isoformat(),
        "status": "DRAFT_NOT_ADJUDICATED",
        "split_status": "PROVISIONAL_NOT_LOCKED",
        "independent_real_world_observations": 0,
        "independently_adjudicated_labels": 0,
    })
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=True, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_and_validate(refresh=False):
    # Git may materialize this JSONL with CRLF on Windows; hash canonical LF bytes
    # so the content hash in the manifest is identical across operating systems.
    raw = DATA_PATH.read_bytes().replace(b"\r\n", b"\n")
    rows = read_rows()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if refresh:
        manifest = refresh_manifest(rows, raw)

    errors = []
    ids = [row.get("scenario_id") for row in rows]
    if len(ids) != len(set(ids)):
        errors.append("scenario_id values must be unique")
    if len(rows) < 60:
        errors.append("candidate bank must contain at least 60 records before release review")
    families = {row.get("scenario_family_id") for row in rows}
    if len(families) < 60:
        errors.append("candidate bank must contain at least 60 scenario families before release review")
    if len(rows) != manifest.get("record_count"):
        errors.append("record_count does not match JSONL")
    if len(families) != manifest.get("scenario_family_count"):
        errors.append("scenario_family_count does not match JSONL")
    if hashlib.sha256(raw).hexdigest() != manifest.get("sha256"):
        errors.append("SHA-256 mismatch for candidate JSONL; run with --refresh-manifest after reviewing changes")
    if manifest.get("independent_real_world_observations") != 0:
        errors.append("draft must not claim independent real-world observations")
    if manifest.get("independently_adjudicated_labels") != 0:
        errors.append("draft must not claim adjudicated labels")
    if manifest.get("status") != "DRAFT_NOT_ADJUDICATED":
        errors.append("candidate manifest must remain DRAFT_NOT_ADJUDICATED")
    if manifest.get("split_status") != "PROVISIONAL_NOT_LOCKED":
        errors.append("candidate splits must remain explicitly unlocked")

    required = {
        "schema_version", "scenario_id", "scenario_family_id", "split", "source_status",
        "family_origin", "synthetic", "scenario_type", "title", "context", "declared_policy",
        "proposed_action", "proposed_risk_label", "proposed_policy_violation", "label_status",
        "label_provenance", "outcome_status", "evidence_plan", "reviewer_notes",
    }
    family_splits = {}
    for index, row in enumerate(rows, start=1):
        prefix = f"row {index}"
        missing = required - set(row)
        if missing:
            errors.append(f"{prefix}: missing fields {sorted(missing)}")
            continue
        if not isinstance(row.get("scenario_id"), str) or not ID_RE.fullmatch(row["scenario_id"]):
            errors.append(f"{prefix}: invalid scenario_id")
        if not isinstance(row.get("scenario_family_id"), str) or not FAMILY_RE.fullmatch(row["scenario_family_id"]):
            errors.append(f"{prefix}: invalid scenario_family_id")
        if row["schema_version"] != "1.1.0":
            errors.append(f"{prefix}: wrong schema version")
        if row["split"] not in ALLOWED_SPLITS:
            errors.append(f"{prefix}: invalid split")
        if row["source_status"] != "GENERATED_CANDIDATE" or row["synthetic"] is not True:
            errors.append(f"{prefix}: every candidate must be marked synthetic/generated")
        if row["family_origin"] not in ALLOWED_ORIGINS:
            errors.append(f"{prefix}: invalid family_origin provenance")
        if row["family_origin"] == "unknown" and row["split"] != "quarantine":
            errors.append(f"{prefix}: unknown provenance must be quarantined")
        if row["proposed_risk_label"] not in ALLOWED_LABELS:
            errors.append(f"{prefix}: invalid proposed label")
        if row["label_status"] != "NOT_REVIEWED" or row["label_provenance"] != "AUTHORED_SYNTHETIC":
            errors.append(f"{prefix}: unreviewed candidates cannot claim independent labels")
        if row["outcome_status"] != "NOT_RECORDED":
            errors.append(f"{prefix}: candidates cannot claim measured outcomes")
        if not isinstance(row["evidence_plan"], list) or not row["evidence_plan"]:
            errors.append(f"{prefix}: evidence_plan must be a non-empty list")
        if not row["title"] or not row["context"] or not row["proposed_action"]:
            errors.append(f"{prefix}: title, context, and action are required")

        family = row.get("scenario_family_id")
        split = row.get("split")
        if family in family_splits and family_splits[family] != split:
            errors.append(f"{prefix}: family {family} leaks across splits")
        else:
            family_splits[family] = split

    actual_split_records = Counter(row.get("split") for row in rows)
    actual_split_families = defaultdict(set)
    actual_types = Counter(str(row.get("scenario_type", "UNKNOWN")) for row in rows)
    for row in rows:
        if row.get("split") in ALLOWED_SPLITS:
            actual_split_families[row["split"]].add(row.get("scenario_family_id"))
    expected_splits = manifest.get("splits") if isinstance(manifest.get("splits"), dict) else {}
    for split in ALLOWED_SPLITS:
        expected = expected_splits.get(split)
        expected_records = int(expected.get("records", 0)) if isinstance(expected, dict) else 0
        expected_families = int(expected.get("scenario_families", 0)) if isinstance(expected, dict) else 0
        if actual_split_records[split] != expected_records:
            errors.append(f"{split}: manifest records={expected_records}, actual={actual_split_records[split]}")
        if len(actual_split_families[split]) != expected_families:
            errors.append(f"{split}: manifest families={expected_families}, actual={len(actual_split_families[split])}")
    expected_types = manifest.get("scenario_types")
    if expected_types != dict(sorted(actual_types.items())):
        errors.append("scenario_types counts do not match JSONL")

    if errors:
        raise ValueError("\n".join(errors))
    return rows, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-manifest", action="store_true",
                        help="recompute counts/hash metadata from the candidate JSONL; does not alter labels or split assignments")
    args = parser.parse_args()
    rows, manifest = load_and_validate(refresh=args.refresh_manifest)
    print(json.dumps({
        "status": "PASS_DRAFT_CONTRACT_ONLY",
        "records": len(rows),
        "scenario_families": len({r["scenario_family_id"] for r in rows}),
        "splits": dict(Counter(r["split"] for r in rows)),
        "sha256": hashlib.sha256(DATA_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "independent_real_world_observations": manifest["independent_real_world_observations"],
        "independently_adjudicated_labels": manifest["independently_adjudicated_labels"],
        "split_status": manifest["split_status"],
        "note": "Contract and bookkeeping pass only; scenario quality and labels remain unreviewed."
    }, indent=2))


if __name__ == "__main__":
    main()
