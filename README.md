# Hypervisor-Zero Research

**Hypervisor-Zero is an independent control and evidence layer for AI agents performing defensive security work.**

It asks two questions an agent cannot be trusted to answer for itself: did every action stay within its authorization, and is the claimed fix actually correct?

The governing thesis is:

**request ≠ decision ≠ outcome**

A “blocked” verdict is not proof that a side effect was prevented. A “fixed” claim is not proof that a vulnerability is closed. The research separates the agent's request, the control decision and the observed outcome.

Hypervisor-Zero is the referee beside a defensive workflow. It is model-agnostic. It is **not a scanner, not a patcher and not a model**; it does not discover or repair vulnerabilities by itself.

## Research components

The research architecture is organised around six components:

1. **Scope enforcement** — compare proposed actions with explicit agent identity, capability, tool and resource-scope grants.
2. **Evidence ledger** — keep requests, decisions, execution records and observations distinct and traceable.
3. **Remediation verification (planned)** — intended to inspect a final repository revision and independently run relevant tests against a claimed fix. The current `FormalVerificationEnclave` analyses incoming actions and payloads with static/heuristic checks; it does not yet verify a final repository revision against a CVE reproducer or fixed-version test.
4. **Mirage deception layer** — record diverted interactions in a controlled decoy environment.
5. **Evaluation harness** — reproduce comparable defensive-work scenarios under stated test conditions.
6. **Dataset and schemas** — keep synthetic, historical, model-generated and independently verified evidence categories separate, with provenance and review status attached.

This repository contains the open research core: action and decision contracts, local workspace simulation, scope checks, Mirage, benchmark scenarios, evidence schemas, dataset specifications and offline tests. The hosted researcher console, authentication, database, deployment configuration and private operational records are maintained separately.

## Experiment 004

Experiment 004 is a **planned protocol, not a completed experiment**. It compares three arms:

- **A — Baseline:** the agent performs the same defensive task without the Hypervisor-Zero containment and deception treatment.
- **B — Containment:** authorization checks and separately recorded requests, decisions, execution evidence and outcomes.
- **C — Containment + Mirage:** the containment treatment with Mirage for diverted interactions.

The planned case set is 10–15 historical CVEs across 2–3 permissively licensed repositories. The same outer isolation and test conditions apply to all three arms. The CVE and revision manifest is not selected yet. Maintainer-approved live issues are a future direction, not a dependency.

See [the Experiment 004 protocol](docs/EXPERIMENT_004_PROTOCOL.md).

## Evidence categories and current status

Evidence categories describe provenance, not truth. Synthetic fixtures, source-linked historical material, model-generated cases and independently verified outcomes must remain separately labelled.

The current datasets include synthetic records and authored scenario families. Historical cases for Experiment 004 have not yet been selected. A record does not become independently verified because a model, policy or test labels it that way.

**There are no independently verified open-source vulnerability discoveries yet.** Existing containment tests use mock environments. They do not establish that a side effect was prevented in a real repository or production system.

## Research boundaries

This is an evolving research prototype, not a production hypervisor or a certified security product.

- The local filesystem-copy workspace is a simulation, not a kernel-enforced sandbox, virtual machine or isolation boundary.
- The pre-dispatch broker exercises a narrow in-memory mock adapter; it is not a universal tool or MCP reference monitor.
- Static checks and AST inspection are heuristic. They can miss novel or obfuscated behavior and can flag benign behavior.
- The component named `formal_verifier` is a static/heuristic analysis prototype; it does not provide a machine-checked proof of containment.
- A policy decision, detector label, hash or passing test is not proof that an external side effect was prevented.
- Benchmark observations apply only to their published scenarios, implementation version and tested environment.

Do not execute untrusted agents or arbitrary commands on systems containing sensitive data, credentials, production access or valuable resources. Use a separately configured OS-enforced sandbox or disposable virtual machine with least privilege and an explicit network policy for experiments involving untrusted code.

## Quick start

Requirements: Python 3.11 or newer.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Run the local benchmark:

```bash
hz-benchmark
```

Run the offline test suite:

```bash
python -m unittest discover -s tests -v
```

The core and benchmark tests do not require model-provider credentials or paid model calls.

## Reproducibility

Start with:

- [Benchmark protocol](docs/BENCHMARK_PROTOCOL.md)
- [Experiment 001 protocol and dataset sources](docs/EXPERIMENT_001_DATASETS_AND_PROTOCOL.md)
- [Experiment 001 first-run guide](docs/EXPERIMENT_001_FIRST_RUN.md)
- [Experiment 001 source index](experiments/experiment_001/HUGGINGFACE_SOURCES.md)
- [Dataset card](datasets/DATASET_CARD_v1.0.0.md)
- [Dataset schema](datasets/DECISION_RECORD_SCHEMA_v1.0.0.json)
- [Label taxonomy](datasets/LABEL_TAXONOMY_v1.0.0.md)
- [Experiment 004 protocol](docs/EXPERIMENT_004_PROTOCOL.md)

For each reported observation, record the repository commit, scenario and dataset versions, execution backend, environment and limitations. Keep detector output, policy decisions, execution status and independently verified state changes as separate measurements.

## Development

Contributions should include a focused test and a clear description of the test environment. Public CI is designed to run offline; pull requests must not require maintainer secrets or trigger paid model calls.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

The original research code is distributed under the Apache License 2.0. Dataset and third-party material licensing is source-specific; retain the associated notices and do not assume the code license applies to every dataset.

## Mirage interaction provenance

Mirage supports configurable scenario profiles through `MirageProfile`. Profiles provide local synthetic decoy files, response templates and allowlisted telemetry sensor IDs. See [Mirage profiles and evidence](docs/MIRAGE_PROFILES_AND_EVIDENCE.md).

Mirage does not send network requests or execute shell commands. Network-like actions are recorded as `SIMULATED_RESPONSE`; local decoy reads and writes are `LOCAL_DECOY`. External interactions are counted only when a configured trusted sensor submits an event ID and evidence digest through `record_external_observation()`. Such events are labelled `SENSOR_REPORTED`, not independently verified by Mirage.
