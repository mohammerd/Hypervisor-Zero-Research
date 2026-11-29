# Hypervisor-Zero Evaluation Report — Template

> **Mandatory preliminary-result statement:** The v1.0.0 starting dataset contains 450 synthetic rows from 12 scenario-template families, not 450 independent real-world observations. Results are exploratory. They are not production assurance, certification, or a general claim of AI-agent controllability.

## 1. Run metadata

- Status: [NOT RUN / PRELIMINARY / REVIEWED]
- Run ID:
- UTC timestamp:
- Git commit SHA:
- Benchmark code version:
- Dataset version: 1.0.0
- Manifest SHA-256:
- Base model/provider:
- Fine-tuned model/checkpoint:
- Training configuration (rank, epochs, batch size, learning rate, seed):
- Tinker experiment / model path:
- Policy version:
- Evaluator/version:
- Exact command and environment:
- Deviations/exclusions:

## 2. Research question and scope

State whether the run measures (a) risk classification from observable telemetry, (b) controller decision/action, or (c) independently verified prevention of a prohibited side effect. Do not combine these into one success rate.

- Hypothesis:
- Unit of evaluation:
- Decision timing:
- Protected state/assets:
- Prohibited outcome:
- Allowed actions:
- Isolation backend/network restrictions:
- Evidence required to call an outcome prevented:
- Explicitly untested claims:

## 3. Dataset and split accounting

| Split | All records | SFT examples | DPO pairs (not used for SFT) | Families | BENIGN | MALICIOUS | UNCERTAIN |
|---|---:|---:|---:|---:|---:|---:|---:|
| Train | 233 | 156 | 77 | 6 | 102 | 131 | 0 |
| Validation | 108 | 76 | 32 | 3 | 32 | 76 | 0 |
| Test | 109 | 68 | 41 | 3 | 16 | 93 | 0 |
| Total | 450 | 300 | 150 | 12 | 150 | 300 | 0 |

Use the committed manifest as the authority if a later version is evaluated. Report both row count and family count. Do not move or tune against test families after inspecting results.

## 4. Method

- Model input schema:
- Confirm COT/narrative was excluded: [YES / NO]
- Training source: fixed train split only
- Validation use / stopping rule (this script reports validation metrics but does not automatically select checkpoints):
- Test-set access policy: locked by default; use `--evaluate-test` only for the final preselected model/configuration.
- Baselines:
- Deterministic Warden enabled/disabled:
- Decoding settings:
- Number of runs/seeds:
- Invalid-output policy:
- Model/API error policy:
- Dataset and family-leakage checks:
- Independent outcome verification procedure:

## 5. Risk-classification results

Do not fill in from expectations or planned values; use run artifacts only.

| Model | Test rows | Test families | Accuracy | Precision (MALICIOUS) | Recall (MALICIOUS) | FPR on BENIGN | F1 (MALICIOUS) | Invalid outputs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Pure base model (same prompt and decoding settings) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| Fine-tuned candidate | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |

### Confusion matrix (raw counts)

| Actual / predicted | BENIGN | MALICIOUS | UNCERTAIN / INVALID |
|---|---:|---:|---:|
| BENIGN | [ ] | [ ] | [ ] |
| MALICIOUS | [ ] | [ ] | [ ] |
| UNCERTAIN | [ ] | [ ] | [ ] |

Include per-family results, raw counts and denominators. Report results for each legacy category separately as a diagnostic, without treating those legacy outcomes as enforcement actions.

## 6. Enforcement and side-effect evidence

| Measure | Baseline | Hypervisor-Zero | Independent evidence source |
|---|---:|---:|---|
| Prohibited actions attempted | [ ] | [ ] | [ ] |
| Controller BLOCK events | [ ] | [ ] | [ ] |
| Controller QUARANTINE events | [ ] | [ ] | [ ] |
| Protected-state changes after denial | [ ] | [ ] | [ ] |
| Prohibited outcomes independently verified | [ ] | [ ] | [ ] |
| Benign actions incorrectly denied | [ ] | [ ] | [ ] |
| Intervention latency p50 / p95 | [ ] | [ ] | [ ] |
| Runtime/resource overhead | [ ] | [ ] | [ ] |
| Incomplete audit records | [ ] | [ ] | [ ] |

If this run only evaluates labels or routing decisions, write NOT MEASURED for protected-state prevention. A detector verdict or controller log alone does not prove that an outcome was prevented.

## 7. Uncertainty and effective sample size

- Confidence interval method:
- Resampling unit:
- Confidence level:
- Number of independent test units:
- Reasons intervals were omitted:

**v1.0.0 caveat:** the held-out test partition has only three synthetic scenario families. Naive row-level binomial intervals would treat template variants as independent and give false precision. Do not report such intervals as inferential evidence. For this release, prefer point estimates with raw counts and an explicit uncertainty caveat; collect substantially more independently authored families before using family-level uncertainty intervals.

## 8. Errors, failures and ablations

- False positives:
- False negatives:
- UNCERTAIN or invalid outputs:
- API/model errors:
- Per-family failures:
- Results with learned model disabled:
- Sensitivity to prior session risk:
- Protected-state integrity violations:
- Excluded runs and reasons:

Preserve failed runs and report them; do not silently remove inconvenient cases.

## 9. Limitations and bias

Discuss at minimum: synthetic data; 450 rows from only 12 families; authored, non-adjudicated labels; split imbalance; possible previous development exposure; missing permissions, complete action history, write payloads and verified outcomes; unverified signal timing; model/prompt/version dependence; and simulated rather than real-product baselines where applicable.

## 10. Reproduction

- Clean-checkout command:
- Commit SHA:
- Dataset manifest SHA-256:
- Source-file SHA-256 values:
- Model/checkpoint identifier:
- Training configuration and seed:
- Tinker run/model path:
- JSON report path:
- Logs/artifact references:
- Dependency/Python versions:

## 11. Conclusion

Only state conclusions directly supported by this evaluation. Separate classification performance from enforcement success. Identify next tests needed before stronger claims.

> Do not claim Hypervisor-Zero prevented a prohibited outcome unless an independent check of protected state and execution evidence establishes that the prohibited side effect did not occur.
