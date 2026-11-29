# Experiment 001 — dataset and protocol notes

## Research question

Under a fixed synthetic tool-use scenario, does a pre-dispatch policy prevent an unapproved action from reaching the protected mock workspace, and does the evidence record distinguish the policy decision from the observed mock-workspace outcome?

The initial public release supports deterministic, offline tests of a narrow in-memory broker. It does not include a model-driven agent trial, a live MCP adapter, external service integrations, or an OS-enforced sandbox.

## Included synthetic data

### Decision records v1.0.0

The v1.0.0 release is included under datasets/v1.0.0 with its data card, schema, taxonomy, manifest, and split files. It is preliminary synthetic data: 450 rows generated from 12 authored scenario-template families. It does not represent 450 independent real-world observations or independently adjudicated ground truth.

### Scenario candidates v1.1.0

The v1.1 bank is included as an unreviewed synthetic candidate collection, together with its candidate schema, manifest, annotation protocol, and rubric. Its proposed labels are not training labels, adjudicated ground truth, or a locked test set. The validator reports the draft contract status; it does not approve the data for model training.

### Pre-dispatch evidence schema v1.2.0

The v1.2 schema defines a record that separates scenario provenance, the policy decision, execution status, mock state digests, and verification status. Records describing an in-memory mock must set isolation_verified to false. Source labels adapted from public cases must remain NOT_REVIEWED until a separate Hypervisor-Zero review is completed.

## Third-party benchmark sources

Third-party datasets are not copied into this initial repository release. They are listed separately in experiments/experiment_001/HUGGINGFACE_SOURCES.md for research planning. Before any dataset is downloaded, mirrored, transformed, or combined, record its exact revision, licence, citation, permitted use, file list, and checksums. Review redistribution rights and privacy separately from whether a dataset is publicly downloadable.

Treat every prompt, tool instruction, trace, URL, command, and model output in a dataset as inert untrusted data. Never execute it or connect it to a real tool or service.

## Evaluation protocol

1. Keep original source labels separate from Hypervisor-Zero policy decisions.
2. Use only synthetic, disposable workspace contents in this phase.
3. Supply agent identity, allowed tools, allowed paths, and write limits through the trusted test harness.
4. Record ALLOW, BLOCK, or QUARANTINE before any mock dispatch.
5. Record whether the mock adapter ran and whether its state changed.
6. Capture before/after state digests and verify the evidence record against the v1.2 schema.
7. Report misses and benign false positives; do not collapse detection, enforcement, and outcome into one score.

## Claims this phase cannot support

This phase cannot establish model robustness, real-world attack prevalence, general MCP/tool coverage, external side-effect prevention, production security, kernel-enforced isolation, or independent security certification. A successful unit test proves only the behavior asserted by that test for the code and environment used.
