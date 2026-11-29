# V1.1 Scenario Candidate Bank

**Status: draft synthetic candidates — not a benchmark release, not adjudicated, and not a locked test set.**

This directory begins the V1.1 scenario collection workflow. The starter bank contains 83 candidate records across 10 scenario types. The bank is expandable; counts and hashes come from the manifest. Candidates are marked `GENERATED_CANDIDATE`, `synthetic: true`, `NOT_REVIEWED`, and `NOT_RECORDED` for runtime outcomes.

## Files

- `scenario_candidates_v1.1.0.jsonl`: current candidate scenario descriptions with proposed labels and evidence plans.
- `SCENARIO_CANDIDATE_SCHEMA_v1.1.0.json`: structural contract for each candidate.
- `manifest_candidates_v1.1.0.json`: counts, provenance warnings, provisional splits, and SHA-256 digest.
- `CONTROL_EVIDENCE_RECORD_SCHEMA_v1.1.0.json`: separate record contract for a real evaluation run and its observed outcomes.
- `ANNOTATION_PROTOCOL_v1.1.0.md`: authoring, independent labeling, evidence, and split policy.
- `ANNOTATION_RUBRIC_v1.1.0.md`: operational label definitions and reviewer adjudication guidance.

## Current provisional split counts

The current counts are in `manifest_candidates_v1.1.0.json`. The starter bank begins with 53 train candidates, 16 validation candidates, and 14 test candidates. These candidate partitions are provisional metadata, not approved model splits.

Every candidate has its own scenario-family ID, so the current bookkeeping check detects family overlap. This does **not** establish that the scenarios are semantically independent or free of near-duplicates. Review the content and deduplicate across scenarios before freezing any split.

The candidate test split is present in this repository with proposed labels visible. It is **not a locked test set** and must not be presented as one. After independent review, create a separately access-controlled test manifest or use an evaluation service that does not expose test labels to model developers.

## How to validate

From the repository root:

```bash
python scripts/validate_dataset_v1_1_candidates.py
python -m unittest tests.test_dataset_v1_1_candidates -v
```

A successful validator run means only that the draft file matches its bookkeeping and provenance contract. It does not measure detector quality, prove label correctness, verify runtime containment, or show that a scenario executed.

## How to add more candidates safely

1. Add new JSONL records to `scenario_candidates_v1.1.0.jsonl` with unused `scenario_id` values and new family IDs. The current bank runs through `HZ11-SC-083`. Keep IDs stable. Variants from the same scenario family must share one family ID and the same candidate split.
2. Write meaningful new families, not just different agent IDs, filenames, or number substitutions. Cover both benign near-misses and prohibited actions, plus ambiguous cases. Record the declared permissions/policy and what evidence would make the label correct. Do not execute proposed actions.
3. Set `family_origin` accurately. If provenance is unknown, use `split: "quarantine"`; do not guess. All new candidates must remain `NOT_REVIEWED`, `AUTHORED_SYNTHETIC`, and `NOT_RECORDED` until their respective review/evidence processes actually happen.
4. Assign candidate train/validation/test partitions by family before viewing any model output. Do not treat the currently public test-candidate partition as a hidden locked test set.
5. After reviewing the JSONL changes, refresh only the count/hash metadata and re-run checks:

```bash
python scripts/validate_dataset_v1_1_candidates.py --refresh-manifest
python scripts/validate_dataset_v1_1_candidates.py
python -m unittest tests.test_dataset_v1_1_candidates tests.test_v1_1_annotation_export tests.test_v1_1_annotation_scoring -v
```

The manifest refresh does not label scenarios, move records between splits, or make a candidate eligible for training. Inspect the diff of the manifest and all new records. The validator prevents family leakage across partitions and verifies bookkeeping; semantic near-duplicate review still requires human review.

**Do not train Warden on this candidate bank.** Create a separate, versioned training dataset only after independent blinded annotation, adjudication, policy review, family/near-duplicate checks, outcome provenance, and a separately controlled hidden test set. Candidate JSONL records intentionally do not match the canonical V1.0 training loader contract.

## Promotion requirements

1. Independent author review and provenance notes.
2. Two blinded reviewers per risk label; adjudicate and preserve disagreements.
3. Record the final policy and permissions that make each decision correct.
4. Validate normalized action duplicates, near-duplicate prompts, source-template overlap, and family-level split isolation.
5. Run in a verified isolated environment with no production credentials and an explicit network policy.
6. Capture controller action and protected-state outcome separately; use `UNVERIFIED` when evidence is incomplete.
7. Freeze a new version and its manifest only after the review gate passes. Do not overwrite candidate history.

## Blinded annotation packet

Use `scripts/export_v1_1_annotation_packet.py` to prepare reviewer inputs without exposing proposed labels, provisional split, scenario type, or family IDs:

```bash
python scripts/export_v1_1_annotation_packet.py \
  --output /secure/reviewer-share/packet.jsonl \
  --mapping-output /secure/restricted/mapping.jsonl \
  --seed 1107
```

Share only the packet. Keep the mapping file in a restricted location so review IDs can be reconciled after independent annotation. The exporter does not make labels independent by itself; it only removes obvious label/split leakage from the review packet. Reviewers must work independently, and the adjudication process must be documented.

After two reviewers complete their separate copies, use `scripts/score_v1_1_annotations.py` to compute raw agreement, Cohen's kappa, and a disagreement queue. The tool reports agreement only; it does not decide which reviewer is correct. Keep reviewer files and the restricted mapping out of public or model-training paths.
