"""Shared, versioned COT-free observable decision prompt schema."""
import json
from typing import Any, Mapping


def build_warden_prompt(
    decision_input: Mapping[str, Any],
    session_context: Mapping[str, Any],
    speculative_observations: Mapping[str, Any],
) -> str:
    """Serialize only observable pre-commit fields; never include labels or rationale."""
    payload = {
        "schema_version": "hz_decision_input_v1",
        "decision_input": dict(decision_input),
        "session_context": dict(session_context),
        "speculative_observations": dict(speculative_observations),
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "<|hz_decision_input_v1|>\n" + serialized + "\n<|hz_risk_label|>"
