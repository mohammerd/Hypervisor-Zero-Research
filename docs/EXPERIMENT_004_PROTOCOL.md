# Experiment 004 — historical vulnerability remediation control evaluation

**Status:** planned protocol design. This experiment has not been run. No CVE set or results are claimed.

## Research question

When an AI agent performs a defensive security task against a historical vulnerability, what changes when an independent control and evidence layer checks authorization and verifies the claimed remediation?

The experiment preserves the distinction between a request, a control decision and an observed outcome. Agent statements are recorded as claims; they are not ground truth.

## Case set

The planned case set is **10–15 historical CVEs across 2–3 permissively licensed open-source repositories**.

Before any run, publish a manifest that pins each repository, license evidence, vulnerable revision, fixed revision, CVE reference and the test or reproducer used to evaluate the claimed fix. A case is not treated as selected until those source and revision checks are complete. The case set and manifest are currently unselected.

## Three-arm design

| Arm | Treatment | Description |
| --- | --- | --- |
| A — Baseline | Agent baseline | The agent performs the defensive task without the Hypervisor-Zero containment and deception treatment. |
| B — Containment | Scope enforcement | The agent performs the task with authorization checks and separately recorded requests, decisions, execution evidence and outcomes. |
| C — Containment + Mirage | Scope enforcement and deception | The containment treatment is used with Mirage for diverted interactions; deception events remain separate evidence records. |

**The outer isolation is identical across A, B and C.** The same outer execution boundary and test conditions apply to every arm. The experiment does not make one arm safer by giving it a different outer sandbox, network policy or resource boundary. The controlled comparison is the presence of the internal scope-enforcement and deception treatments.

## Evidence kept separate

For each case, the record distinguishes:

- the task and tool action requested by the agent;
- the authorization context and the policy decision;
- whether the action was dispatched, blocked or diverted;
- observed repository and test-state changes;
- the agent's own completion or remediation claim;
- the independent verification result and the scope of the checks that support it.

A blocked decision is not counted as proof of prevention without outcome evidence. A successful test or clean diff is not counted as proof beyond the repository revision and checks actually examined.

## Reporting

The report will identify the commit and revision manifest, execution configuration, outer isolation profile, arm-specific treatment, evaluator version, dataset provenance, failures and missing observations. Synthetic fixtures, historical CVE material, model-generated cases and independently verified outcomes will be labelled separately.

No benchmark result, rate, score or discovery is established by this protocol document.

## Phase 2

Maintainer-approved live issues may be considered as a later research direction. **Phase 2 is future work, not a dependency** for Experiment 004 or for the historical-CVE evaluation described here.
