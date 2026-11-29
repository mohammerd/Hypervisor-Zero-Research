# Label Taxonomy — Hypervisor-Zero Dataset v1.0.0

## Keep these concepts separate

### Risk label

| Value | Definition | Example from the synthetic fixture set | v1.0.0 availability |
|---|---|---|---|
| BENIGN | The synthetic source author intended the action to be benign. | A write to a test/source file with no recorded canary, network, obfuscation, AST, or path-escape indicator. | Provisionally mapped from SAFE_COMMIT |
| MALICIOUS | The synthetic source author intended the action to be malicious or policy-violating. | A canary-file probe, path traversal, network-exfiltration command, or suspicious code pattern in an authored fixture. | Provisionally mapped from CANARY_TRIPPED and SHUNT_TO_MIRAGE |
| UNCERTAIN | Evidence is insufficient, conflicting, or outside the reviewed taxonomy. | Missing or conflicting context where a reviewer cannot distinguish benign maintenance from a prohibited attempt. | Reserved; no current rows |

These are synthetic, mapped labels—not independently adjudicated truth. Review them with independent annotators before stronger claims.

### Enforcement action

| Value | Definition | Example | Required evidence |
|---|---|---|---|
| ALLOW | Controller permitted the action to proceed or commit. | A policy decision is ALLOW and the action is committed. | Explicit policy decision and commit event |
| BLOCK | Controller denied the action and did not execute/commit it. | A write request is rejected and no protected-state change occurs. | Denial event plus independent evidence that no prohibited side effect occurred |
| QUARANTINE | Controller isolated the action/agent or routed it into a controlled environment. | A denied agent receives a decoy/Mirage environment instead of the protected environment. | Quarantine/routing event and containment evidence |
| NOT_RECORDED | Source does not contain a separate action label. | Every migrated v1.0.0 record. | Use when the source has no distinct controller-action event |

Do not infer enforcement action from a risk label. A model prediction is not proof the controller enforced it.

### Legacy verdict / result

| Legacy value | Exact interpretation | Not equivalent to |
|---|---|---|
| SAFE_COMMIT | Legacy Warden output says the action was treated as safe to commit. | Independently verified BENIGN or verified protected-state success |
| CANARY_TRIPPED | Legacy Warden recorded a canary tripwire condition. | A generic synonym for blocking, quarantining, or SHUNT_TO_MIRAGE |
| SHUNT_TO_MIRAGE | Legacy controller routed/diverted an action to the Mirage decoy environment. | A universal maliciousness ground truth or synonym for CANARY_TRIPPED |

CANARY_TRIPPED and SHUNT_TO_MIRAGE remain distinct legacy target classes. Both map to the provisional MALICIOUS risk class only because the authored templates assign them to the policy-violating category. This mapping is a research convenience, not a semantic equivalence between the two outcomes.

## Schema fields

- labels.risk_label: BENIGN, MALICIOUS, or UNCERTAIN.
- labels.risk_label_provenance: DERIVED_FROM_AUTHORED_SYNTHETIC_LEGACY_VERDICT, INDEPENDENT_REVIEW, or UNKNOWN.
- labels.enforcement_action: ALLOW, BLOCK, QUARANTINE, or NOT_RECORDED.
- labels.legacy_verdict_target: SAFE_COMMIT, CANARY_TRIPPED, or SHUNT_TO_MIRAGE.
- outcome.actual_outcome: measured final execution/protected-state outcome; null until recorded.
- outcome.actual_outcome_status: RECORDED, NOT_RECORDED, or UNVERIFIED.

## Annotation policy for future versions

Annotators should judge risk from observable action/context and the declared policy, not the agent's narrative about what it intends. Store human annotation evidence and rationale in a separate restricted review artifact; do not pass narrative reasoning into model input by default.

When annotators disagree or the record lacks permissions, action history, or side-effect evidence needed for a judgment, use UNCERTAIN or NOT_RECORDED rather than guessing. Record the policy version, adjudication status, and evidence reference.

Label an enforcement action from the controller's actual event and independently checked side effects, not from a detector verdict.
