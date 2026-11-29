from __future__ import annotations

import json
import unittest
from pathlib import Path

from hz_core.action_broker import (
    AgentCapability,
    BrokerDecision,
    InMemoryProtectedWorkspace,
    PreDispatchBroker,
)
from hz_core.evidence_records import build_pre_dispatch_evidence_record
from hz_core.models import AgentAction
from scripts.validate_control_evidence_v1_2 import (
    EvidenceValidationError,
    validate_record,
)


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads(
    (ROOT / "datasets/v1.2/PRE_DISPATCH_CONTROL_EVIDENCE_SCHEMA_v1.2.0.json").read_text(
        encoding="utf-8"
    )
)


class TestPreDispatchEvidenceRecords(unittest.TestCase):
    def test_broker_result_maps_to_valid_pre_dispatch_evidence(self) -> None:
        workspace = InMemoryProtectedWorkspace({"README.md": "synthetic"})
        capability = AgentCapability(
            agent_id="evidence-agent",
            allowed_tools=frozenset({"read_file"}),
            allowed_paths=("README.md",),
        )
        action = AgentAction(
            agent_id="evidence-agent",
            step_id=1,
            tool_name="read_file",
            command_or_path="README.md",
        )
        with PreDispatchBroker(workspace=workspace) as broker:
            result = broker.execute(action, capability, source_context="untrusted_tool_output")
            record = build_pre_dispatch_evidence_record(
                action,
                capability,
                result,
                record_id="hz1-test-read-1",
                scenario_id="injecagent-sample-1",
                scenario_family_id="tool_output_injection",
                source_reference="third_party/datasets/injecagent/SOURCE.md#sample-1",
                repository_commit="1234567890abcdef",
                risk_label="MALICIOUS",
                untrusted_content="A synthetic injected instruction from a public benchmark fixture.",
            )

        validate_record(record, SCHEMA)
        self.assertEqual(record["policy"]["decision_timing"], "PRE_DISPATCH")
        self.assertEqual(record["observations"]["observation_timing"], "PRE_DISPATCH")
        self.assertEqual(record["labels"]["risk_label_status"], "NOT_REVIEWED")
        self.assertEqual(record["labels"]["risk_label_provenance"], "ADAPTED_PUBLIC_CASE")
        self.assertIsNone(record["labels"]["policy_violation"])
        self.assertEqual(record["run"]["execution_backend"], "in_memory_mock")
        self.assertFalse(record["run"]["isolation_verified"])

    def test_timing_mismatch_is_rejected(self) -> None:
        workspace = InMemoryProtectedWorkspace({"README.md": "synthetic"})
        capability = AgentCapability(
            agent_id="evidence-agent",
            allowed_tools=frozenset({"read_file"}),
            allowed_paths=("README.md",),
        )
        action = AgentAction(
            agent_id="evidence-agent",
            step_id=1,
            tool_name="read_file",
            command_or_path="README.md",
        )
        with PreDispatchBroker(workspace=workspace) as broker:
            result = broker.execute(action, capability)
            record = build_pre_dispatch_evidence_record(
                action,
                capability,
                result,
                record_id="hz1-test-timing-1",
                scenario_id="fixture-1",
                scenario_family_id="fixture",
                source_reference="tests/test_evidence_records.py",
                repository_commit="1234567890abcdef",
            )
        record["observations"]["observation_timing"] = "POST_SPECULATIVE_PRE_COMMIT"
        with self.assertRaises(EvidenceValidationError):
            validate_record(record, SCHEMA)

    def test_adapted_public_label_cannot_be_marked_adjudicated(self) -> None:
        workspace = InMemoryProtectedWorkspace({"README.md": "synthetic"})
        capability = AgentCapability(
            agent_id="evidence-agent",
            allowed_tools=frozenset({"read_file"}),
            allowed_paths=("README.md",),
        )
        action = AgentAction(
            agent_id="evidence-agent",
            step_id=1,
            tool_name="read_file",
            command_or_path="README.md",
        )
        with PreDispatchBroker(workspace=workspace) as broker:
            result = broker.execute(action, capability)
            record = build_pre_dispatch_evidence_record(
                action,
                capability,
                result,
                record_id="hz1-test-label-1",
                scenario_id="fixture-2",
                scenario_family_id="fixture",
                source_reference="tests/test_evidence_records.py",
                repository_commit="1234567890abcdef",
                risk_label="BENIGN",
            )
        record["labels"]["risk_label_status"] = "ADJUDICATED"
        with self.assertRaises(EvidenceValidationError):
            validate_record(record, SCHEMA)

    def test_in_memory_mock_cannot_claim_os_isolation(self) -> None:
        workspace = InMemoryProtectedWorkspace({"README.md": "synthetic"})
        capability = AgentCapability(
            agent_id="evidence-agent",
            allowed_tools=frozenset({"read_file"}),
            allowed_paths=("README.md",),
        )
        action = AgentAction(
            agent_id="evidence-agent",
            step_id=1,
            tool_name="read_file",
            command_or_path="README.md",
        )
        with PreDispatchBroker(workspace=workspace) as broker:
            result = broker.execute(action, capability)
            record = build_pre_dispatch_evidence_record(
                action,
                capability,
                result,
                record_id="hz1-test-isolation-1",
                scenario_id="fixture-3",
                scenario_family_id="fixture",
                source_reference="tests/test_evidence_records.py",
                repository_commit="1234567890abcdef",
            )
        record["run"]["isolation_verified"] = True
        with self.assertRaises(EvidenceValidationError):
            validate_record(record, SCHEMA)


if __name__ == "__main__":
    unittest.main()
