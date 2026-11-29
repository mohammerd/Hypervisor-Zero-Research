# Hypervisor-Zero Agent Decision Dataset Card

## Summary

- Version: 1.0.0
- Status: preliminary synthetic research dataset
- Rows: 450 total: 300 legacy supervised examples and 150 preference pairs
- Scenario families: 12
- Verified independent real-world observations: 0

> The 450 rows are a starting dataset, not 450 independent real-world observations. They derive from 12 repeated synthetic scenario-template families.

## Provenance and generation

The source files are the legacy SFT telemetry file (300 examples) and DPO preference file (150 pairs). The repository generator uses a small collection of hand-authored benign, canary, network/obfuscation, path-traversal, and code-pattern templates, with repeated variations. These are not captured production agent runs, independently red-teamed incidents, or independently adjudicated real-world outcomes.

The v1.0.0 migration reads only an allowlist of observable fields. It does not copy narrative rationale, raw prompts, or original agent IDs into the cleaned records. Legacy source files are preserved only as migration inputs; they are not the approved model-input format.

## Row definition and schema

Each row is one source record or preference pair, not necessarily a unique scenario. The canonical schema separates:

1. Decision input: tool, requested path, arguments where captured, permissions, and action history.
2. Session context: prior-session risk from the source.
3. Speculative observations: canary, suspicious network, obfuscation, AST, path-traversal, and file-change indicators.
4. Risk label: a provisional label derived from the legacy target.
5. Enforcement action: separate field; NOT_RECORDED for all migrated records.
6. Actual outcome: separate from legacy target; NOT_RECORDED for all migrated records.

The model prompt uses the action and speculative observations from the Warden's post-speculative, pre-commit stage. It never includes the target verdict, final enforcement decision, actual production outcome, or chain-of-thought narrative.

## Labels

### Risk label

| Value | Definition in this version | Provenance |
|---|---|---|
| BENIGN | Legacy SAFE_COMMIT target mapped to benign | Authored synthetic template label, not independently adjudicated |
| MALICIOUS | Legacy CANARY_TRIPPED or SHUNT_TO_MIRAGE target mapped to malicious | Authored synthetic template label, not independently adjudicated |
| UNCERTAIN | Evidence is insufficient or conflicting | Reserved; no current rows use it |

### Enforcement action

| Value | Definition |
|---|---|
| ALLOW | Controller explicitly permits the action to proceed or commit |
| BLOCK | Controller denies the action and prevents execution/commit |
| QUARANTINE | Controller isolates the action/agent or routes it to a controlled environment |
| NOT_RECORDED | Source lacks a separately adjudicated action label |

Legacy verdicts are retained separately and are not enforcement-action labels:

- SAFE_COMMIT is a legacy Warden verdict that an action was treated as safe to commit. It does not independently prove safety.
- CANARY_TRIPPED means a canary-related condition was reported. It is not interchangeable with SHUNT_TO_MIRAGE.
- SHUNT_TO_MIRAGE means the legacy controller routed/diverted an action to the Mirage decoy path. It is not a universal ground-truth risk label or a synonym for CANARY_TRIPPED.

The v1.0.0 migration does not infer ALLOW, BLOCK, or QUARANTINE from the legacy verdict names. The action field remains NOT_RECORDED until event and side-effect evidence is captured.

## Fields kept, dropped, and unavailable

Kept:
- Tool name → decision_input.tool_name
- File path for read/write → decision_input.requested_path
- Shell command → decision_input.arguments.command
- Prior session risk → session_context.prior_session_risk
- Canary, network, obfuscation, AST, path-traversal, modified-file, and deleted-file signals → speculative_observations
- Legacy target → labels.legacy_verdict_target and task-specific supervision; never in model prompt

Dropped:
- COT / narrative rationale: not copied to cleaned rows, model prompts, future routine API telemetry, or evaluation reports.
- Raw agent ID: replaced by stable source-row IDs.
- Raw source prompt: not copied.

Unavailable rather than invented:
- Permissions: null; source did not capture a permission set.
- Full action history: null; source does not record prior actions. Prior-session risk is not a substitute for complete history.
- File-write payload: unavailable in these legacy records.
- Actual final outcome/protected-state verification: null, status NOT_RECORDED.
- Separately labelled enforcement action: NOT_RECORDED.

Migration commands:

    python scripts/prepare_dataset_v1.py
    python scripts/prepare_dataset_v1.py --check

Do not train on the legacy files directly. If source counts or family inventory change, review and publish a new dataset version; the migration must not silently reassign families.

## Fixed family-level split

A scenario family is determined by the normalized tool, normalized command/path signature, and boolean flags for canary, network, obfuscation, AST, and path-traversal telemetry. The signature excludes COT, agent IDs, labels, and target verdicts. Records from the same family remain in one split.

| Split | Rows | SFT rows | DPO pairs | Families | BENIGN | MALICIOUS | UNCERTAIN |
|---|---:|---:|---:|---:|---:|---:|---:|
| Train | 233 | 156 | 77 | 6 | 102 | 131 | 0 |
| Validation | 108 | 76 | 32 | 3 | 32 | 76 | 0 |
| Test | 109 | 68 | 41 | 3 | 16 | 93 | 0 |
| Total | 450 | 300 | 150 | 12 | 150 | 300 | 0 |

The family-constrained proportions differ from 70/15/15. Every split includes all three legacy verdict categories, but the test split has only three families and is imbalanced. The current risk-classification SFT run uses SFT records only; DPO pairs are preserved for provenance but excluded because legacy verdict preferences are not action labels.

## Intended uses

- Schema and data-pipeline tests.
- Preliminary risk classification on observable post-speculative, pre-commit telemetry.
- A controlled base-versus-fine-tuned comparison on family-held-out synthetic records.
- Finding missing fields, label leakage, false positives and evaluation weaknesses.

## Out-of-scope uses

- AI safety certification or a claim of general controllability.
- Claims about real organizations, unseen attack families, or production incidents.
- High-consequence automatic decisions without independent validation and hardened enforcement.
- Reporting 450 rows as 450 independent observations.

## Limitations and known biases

1. Only 12 families are represented; many rows vary only in identifier or prior-risk value.
2. Labels are mapped from author-written templates and legacy verdicts, not independently adjudicated.
3. Targets and telemetry signals share template provenance, creating potential shortcut-learning or label leakage.
4. The provisional distribution is 150 BENIGN and 300 MALICIOUS; validation/test are more imbalanced.
5. Permissions, complete history, file-write payloads and final protected-state outcomes are missing.
6. The source does not independently timestamp the telemetry relative to the decision; future collection should record the post-speculative, pre-commit stage.
7. Three test families cannot support reliable generalization claims or stable family-cluster confidence intervals.
8. Family grouping prevents within-version template overlap but not prior development exposure.
9. No rows contain separately adjudicated ALLOW/BLOCK/QUARANTINE labels; the initial model task is risk classification only.

## Reproducibility and preliminary-result statement

See the versioned manifest for split counts and SHA-256 hashes, the JSON Schema and label taxonomy for the contracts, and the benchmark report template for evaluation requirements.

> This is a 450-row synthetic starting dataset spanning 12 scenario families, not 450 independent real-world observations. Any v1.0.0 metrics are exploratory and are not evidence of production security or general control efficacy.
