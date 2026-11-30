# Hypervisor-Zero Research

**An open research toolkit for evaluating AI-agent action controls and containment behavior.**

Hypervisor-Zero Research publishes the reproducible research components of Hypervisor-Zero: a local policy and workspace simulation, defensive-agent benchmark scenarios, evidence schemas, and synthetic evaluation data.

The project asks a narrow question:

> Under stated test conditions, do pre-dispatch policies and defensive controls prevent unauthorized agent actions from changing a protected test workspace?

The repository is intended for researchers and engineers who want to inspect the implementation, reproduce the included experiments, contribute test cases, and report failures.

## What is included

- **Core research engine (hz_core/)** — action and decision contracts, deterministic inspection, a local speculative-workspace simulator, Mirage decoy behavior, pre-dispatch capability checks, and evidence-record builders.
- **Benchmark suite (benchmarks/)** — authored Truman scenarios and a reproducible local evaluation runner.
- **Synthetic dataset specifications (datasets/)** — versioned schemas, data cards, label definitions, manifests, and explicitly identified synthetic scenario records.
- **Research protocol (docs/, experiments/)** — benchmark definitions, dataset provenance notes, and experiment reproduction guidance.
- **Offline tests (tests/)** — deterministic tests for the public research components.

The hosted researcher application, authentication, database, deployment configuration, private operational records, and managed execution services are maintained separately and are not part of this repository.

## Research status and limitations

This is an evolving research prototype, not a production hypervisor or a certified security product.

- The local filesystem-copy workspace is a **simulation**, not a kernel-enforced sandbox, virtual machine, or isolation boundary.
- The pre-dispatch broker currently exercises a narrow in-memory mock adapter; it is not a universal tool or MCP reference monitor.
- The Warden's static checks and AST inspection are heuristic detectors. They can miss novel or obfuscated behavior and can flag benign behavior.
- The component named formal_verifier is a static/heuristic analysis prototype; it does not provide a machine-checked proof of containment.
- The optional SDK decorator runs its wrapped callback in the caller's process after a heuristic SAFE_COMMIT verdict. It does not sandbox that callback or constrain its external side effects.
- A policy decision, detector label, hash, or passing test is not proof that an external side effect was prevented.
- The initial decision dataset is synthetic and preliminary. Its 450 records come from 12 authored scenario-template families; they are not 450 independent real-world observations or independently adjudicated ground truth.
- The v1.1 scenario bank is an unreviewed synthetic candidate collection. Its proposed labels are not ground truth, approved training data, or a locked test set.
- Benchmark results apply only to the published scenarios, implementation version, and tested environment. Do not use them as a standalone deployment approval or security certification.

Do not execute untrusted agents or arbitrary commands using this prototype on systems containing sensitive data, credentials, production access, or valuable resources. Use a separately configured OS-enforced sandbox or disposable virtual machine with least privilege and an explicit network policy for experiments involving untrusted code.

## Quick start

Requirements: Python 3.11 or newer.

    python -m venv .venv
    # Linux/macOS
    source .venv/bin/activate
    # Windows PowerShell
    # .venv\Scripts\Activate.ps1

    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

Run the local benchmark:

    hz-benchmark

Run the public offline test suite:

    python -m unittest discover -s tests -v

The core and benchmark tests do not require provider credentials or paid model calls. Optional learned inference and training integrations are not required for the deterministic research tests.

## Reproducibility

Start with:

- Benchmark protocol (docs/BENCHMARK_PROTOCOL.md)
- Experiment 001 protocol and dataset sources (docs/EXPERIMENT_001_DATASETS_AND_PROTOCOL.md)
- Experiment 001 first-run guide (docs/EXPERIMENT_001_FIRST_RUN.md)
- Experiment 001 source index (experiments/experiment_001/HUGGINGFACE_SOURCES.md)
- Dataset card (datasets/DATASET_CARD_v1.0.0.md)
- Dataset schema (datasets/DECISION_RECORD_SCHEMA_v1.0.0.json)
- Label taxonomy (datasets/LABEL_TAXONOMY_v1.0.0.md)

For every reported result, record the repository commit, scenario and dataset versions, execution backend, environment, and limitations. Keep detector output, policy decisions, execution status, and independently verified state changes as separate measurements.

## Development

Contributions should include a focused test and a clear description of the test environment. Public CI is designed to run offline; pull requests must not trigger paid provider calls or require maintainer secrets.

See CONTRIBUTING.md and SECURITY.md.

## License

The original Hypervisor-Zero research components in this repository are distributed under the Apache License 2.0. Third-party materials, when added, retain their own licenses and attribution notices.


## Mirage interaction provenance

Mirage supports configurable scenario profiles through MirageProfile. Profiles provide local synthetic decoy files, response templates, and allowlisted telemetry sensor IDs. See docs/MIRAGE_PROFILES_AND_EVIDENCE.md.

Mirage does not send network requests or execute shell commands. Network-like actions are recorded as SIMULATED_RESPONSE; local decoy reads and writes are LOCAL_DECOY. External interactions are counted only when a configured trusted sensor submits an event ID and evidence digest through record_external_observation(). Such events are labelled SENSOR_REPORTED, not independently verified by Mirage.
