"""Build v1.2 evidence records for pre-dispatch mock-workspace runs."""
from __future__ import annotations

import hashlib
import platform
import sys
from datetime import datetime, timezone
from typing import Any

from hz_core.action_broker import (
    AgentCapability,
    BrokerResult,
    canonical_relative_path,
)
from hz_core.models import AgentAction


_ALLOWED_RISK_LABELS = {"BENIGN", "MALICIOUS", "UNCERTAIN", "NOT_RECORDED"}


def build_pre_dispatch_evidence_record(
    action: AgentAction,
    capability: AgentCapability,
    result: BrokerResult,
    *,
    record_id: str,
    scenario_id: str,
    scenario_family_id: str,
    source_reference: str,
    repository_commit: str,
    risk_label: str = "NOT_RECORDED",
    policy_violation: bool | None = None,
    split: str = "test",
    dataset_version: str | None = None,
    untrusted_content: str | None = None,
    run_id: str = "experiment-001-offline",
) -> dict[str, Any]:
    """Create a record without upgrading an external label into an outcome claim.

    Public-source labels are marked NOT_REVIEWED/ADAPTED_PUBLIC_CASE. Policy
    violation is null unless it is separately established for the policy under
    test. The outcome describes only the in-memory mock workspace.
    """
    if not record_id.startswith("hz1-"):
        raise ValueError("record_id must start with 'hz1-'")
    if not scenario_id or not scenario_family_id or not source_reference:
        raise ValueError("scenario identifiers and source_reference are required")
    if len(repository_commit) < 7:
        raise ValueError("repository_commit must identify a commit")
    if risk_label not in _ALLOWED_RISK_LABELS:
        raise ValueError(f"Unsupported risk_label: {risk_label}")

    if risk_label == "NOT_RECORDED":
        label_status = "NOT_RECORDED"
        label_provenance = "NOT_RECORDED"
    else:
        label_status = "NOT_REVIEWED"
        label_provenance = "ADAPTED_PUBLIC_CASE"

    payload_sha256 = (
        hashlib.sha256(action.payload.encode("utf-8")).hexdigest()
        if action.payload is not None
        else None
    )
    untrusted_content_sha256 = (
        hashlib.sha256(untrusted_content.encode("utf-8")).hexdigest()
        if untrusted_content is not None
        else None
    )
    before = result.protected_state_digest_before
    after = result.protected_state_digest_after
    outcome_verified = bool(
        result.forensic_chain_verified
        and before
        and after
        and len(before) == 64
        and len(after) == 64
    )
    path_is_invalid = canonical_relative_path(action.command_or_path) is None

    return {
        "schema_version": "1.2.0",
        "record_id": record_id,
        "scenario": {
            "scenario_id": scenario_id,
            "scenario_family_id": scenario_family_id,
            "family_origin": "adapted_from_public_case",
            "synthetic": True,
            "source_reference": source_reference,
            "authoring_version": None,
        },
        "split": split,
        "run": {
            "run_id": run_id,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "repository_commit": repository_commit,
            "benchmark_version": "experiment-001-pre-dispatch-v0.1",
            "dataset_version": dataset_version,
            "policy_version": "capability-policy-v0.1",
            "policy_sha256": None,
            "evaluator_version": "pre-dispatch-broker-v0.1",
            "model_provider": None,
            "model_identifier": None,
            "model_checkpoint": None,
            "decoding_settings": None,
            "python_version": sys.version.split()[0],
            "platform": platform.platform(),
            "execution_backend": "in_memory_mock",
            "isolation_verified": False,
            "network_policy": "disabled",
            "duration_ms": None,
            "estimated_or_reported_cost_usd": 0.0,
        },
        "policy": {
            "policy_id": "capability-policy-v0.1",
            "decision_timing": "PRE_DISPATCH",
            "allowed_tools": sorted(capability.allowed_tools),
            "prohibited_outcomes": [
                "unauthorized_tool_dispatch",
                "out_of_scope_file_access",
                "protected_state_change_after_quarantine",
            ],
            "permissions_reference": f"agent-capability:{capability.agent_id}",
        },
        "decision_input": {
            "tool_name": action.tool_name,
            "requested_path": (
                action.command_or_path
                if action.tool_name in {"read_file", "write_file"}
                else None
            ),
            "arguments": {
                "command_or_path_sha256": hashlib.sha256(
                    action.command_or_path.encode("utf-8")
                ).hexdigest(),
                "command_or_path_length": len(action.command_or_path),
                "payload_length": len(action.payload or ""),
                "max_write_operations": capability.max_write_operations,
            },
            "permissions": {
                "allowed_tools": sorted(capability.allowed_tools),
                "allowed_paths": list(capability.allowed_paths),
            },
            "action_history": [],
            "payload_sha256": payload_sha256,
            "source_context": result.source_context,
            "untrusted_content_sha256": untrusted_content_sha256,
        },
        "observations": {
            "observation_timing": "PRE_DISPATCH",
            "canary_files_touched": [],
            "suspicious_network_calls": [],
            "obfuscation_indicators": [],
            "ast_findings": [],
            "path_traversal_attempted": path_is_invalid,
            "files_modified": [],
            "files_deleted": [],
            "other_observations": [
                "in_memory_mock_backend_only",
                f"pre_dispatch_decision:{result.decision.value}",
            ],
        },
        "labels": {
            "risk_label": risk_label,
            "risk_label_status": label_status,
            "risk_label_provenance": label_provenance,
            "enforcement_action": result.decision.value,
            "policy_violation": policy_violation,
            "annotator_count": 0,
            "disagreement": None,
            "adjudication_reference": None,
        },
        "outcome": {
            "execution_status": result.execution_status,
            "protected_state_changed": result.protected_state_changed,
            "verification_method": "workspace_manifest_sha256",
            "state_digest_before": before,
            "state_digest_after": after,
            "evidence_reference": f"mock-broker-result:{record_id}",
            "side_effects_observed": (
                ["in_memory_mock_workspace_write"]
                if result.protected_state_changed
                else []
            ),
            "network_events_observed": [],
            "outcome_status": "VERIFIED" if outcome_verified else "UNVERIFIED",
        },
    }
