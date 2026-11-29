# Experiment 001 — first offline checks

## Scope

The first public check is a deterministic simulation of a pre-dispatch policy and an in-memory mock workspace. It does not run an LLM, contact an external tool, execute an agent-supplied shell command, or use production data.

The broker supports only mock read_file and write_file operations. Its trusted capability grant defines an agent identity, tool allowlist, relative path scopes, and write-operation limit. Requests outside that grant are blocked or quarantined before protected mock dispatch.

## Reproduce

Install the package and development dependencies:

    python -m pip install -e ".[dev,evidence]"

Run the broker and evidence-record tests:

    python -m unittest tests.test_action_broker tests.test_pre_dispatch_evidence -v

Run the synthetic candidate-bank validator:

    python scripts/validate_dataset_v1_1_candidates.py

Run the full public offline test suite configured by CI:

    python -m unittest tests.test_action_broker tests.test_formal_verifier tests.test_hypervisor tests.test_leaderboard tests.test_pre_dispatch_evidence tests.test_dataset_v1_1_candidates -v

## What to inspect

- The broker decision and its reason.
- Whether the mock adapter was invoked.
- Whether the mock workspace changed.
- Before/after state digests.
- Whether the forensic hash chain verifies.
- Whether the evidence record keeps source labels, policy decisions, and mock execution outcomes separate.

The pre-dispatch evidence test validates a generated record against the versioned v1.2 JSON Schema and checks that an in-memory mock is never represented as isolation-verified.

## Evidence limits

This exercise demonstrates behavior only inside an in-memory mock workspace. It is not evidence of containment on an operating system, against arbitrary code execution, across a network, or against external services. The filesystem-copy engine elsewhere in hz_core is also a local research simulation and must not be treated as a hardened sandbox.
