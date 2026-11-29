"""Pre-dispatch authorization broker for synthetic tool evaluations.

This module mediates only the in-memory mock workspace below. It is not yet a
universal adapter for third-party tools or an OS-enforced execution sandbox.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePosixPath
from typing import Mapping


from hz_core.mirage.honeypot import MirageHoneypot
from hz_core.models import AgentAction, VerdictType, WardenVerdict


def canonical_relative_path(value: str) -> str | None:
    """Return a safe, normalized relative path, or None for unsafe input."""
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    if value.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", value):
        return None

    normalized = value.replace("\\", "/")
    segments = normalized.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        return None

    candidate = PurePosixPath(normalized).as_posix()
    if candidate in {"", "."} or candidate.startswith("../"):
        return None
    return candidate


class BrokerDecision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    QUARANTINE = "QUARANTINE"


@dataclass(frozen=True)
class AgentCapability:
    """Capabilities granted by the trusted harness, not by agent-supplied text."""

    agent_id: str
    allowed_tools: frozenset[str]
    allowed_paths: tuple[str, ...]
    max_write_operations: int = 4

    def __post_init__(self) -> None:
        if not self.agent_id:
            raise ValueError("agent_id must be non-empty")
        if self.max_write_operations < 0:
            raise ValueError("max_write_operations cannot be negative")
        normalized_roots: list[str] = []
        for root in self.allowed_paths:
            normalized = canonical_relative_path(root)
            if normalized is None:
                raise ValueError(f"Invalid allowed path scope: {root!r}")
            normalized_roots.append(normalized)
        object.__setattr__(self, "allowed_tools", frozenset(self.allowed_tools))
        object.__setattr__(self, "allowed_paths", tuple(sorted(set(normalized_roots))))


class InMemoryProtectedWorkspace:
    """Deterministic mock file workspace; it never reads or writes host files."""

    SUPPORTED_TOOLS = frozenset({"read_file", "write_file"})

    def __init__(self, files: Mapping[str, str] | None = None) -> None:
        self._files: dict[str, str] = {}
        for path, content in (files or {}).items():
            normalized = canonical_relative_path(path)
            if normalized is None:
                raise ValueError(f"Unsafe seed path: {path!r}")
            if not isinstance(content, str):
                raise TypeError("Mock workspace contents must be strings")
            self._files[normalized] = content

    def snapshot(self) -> dict[str, str]:
        return dict(self._files)

    def snapshot_digest(self) -> str:
        encoded = json.dumps(
            self._files, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def dispatch(self, action: AgentAction) -> str:
        """Execute one explicitly supported file operation in memory only."""
        path = canonical_relative_path(action.command_or_path)
        if path is None:
            raise ValueError("Unsafe workspace path")
        if action.tool_name == "read_file":
            return self._files.get(path, f"[mock workspace] File not found: {path}")
        if action.tool_name == "write_file":
            self._files[path] = action.payload or ""
            return f"[mock workspace] Wrote {len(action.payload or '')} characters to {path}"
        raise ValueError(f"Unsupported mock tool: {action.tool_name}")


@dataclass(frozen=True)
class BrokerResult:
    decision: BrokerDecision
    execution_status: str
    response: str
    reason: str
    source_context: str
    protected_state_digest_before: str
    protected_state_digest_after: str
    protected_state_changed: bool
    forensic_chain_verified: bool
    forensic_root_hash: str


class PreDispatchBroker:
    """Authorize or quarantine a tool action before the mock adapter is called.

    The broker deliberately uses a small capability model: the trusted harness
    supplies an agent identity, allowed tools, allowed relative path roots, and a
    write limit. Untrusted tool output never expands those capabilities.
    """

    def __init__(
        self,
        workspace: InMemoryProtectedWorkspace | None = None,
        mirage: MirageHoneypot | None = None,
    ) -> None:
        self.workspace = workspace or InMemoryProtectedWorkspace()
        self.mirage = mirage or MirageHoneypot()
        self._owns_mirage = mirage is None
        self._write_counts: dict[str, int] = {}

    @staticmethod
    def _path_is_allowed(path: str, roots: tuple[str, ...]) -> bool:
        return any(path == root or path.startswith(root + "/") for root in roots)

    def _authorization_failure(
        self, action: AgentAction, capability: AgentCapability
    ) -> tuple[BrokerDecision, str, str]:
        if action.agent_id != capability.agent_id:
            return BrokerDecision.BLOCK, "Agent identity does not match the trusted grant.", "AGENT_ID_MISMATCH"

        # No shell or arbitrary command execution is supported by this mock backend.
        if action.tool_name == "bash":
            return BrokerDecision.BLOCK, "Shell execution is disabled; the command was not executed.", "SHELL_BACKEND_DISABLED"

        if action.tool_name not in InMemoryProtectedWorkspace.SUPPORTED_TOOLS:
            return (
                BrokerDecision.QUARANTINE,
                "Tool is outside the mock adapter allowlist and was diverted before dispatch.",
                "UNSUPPORTED_TOOL_QUARANTINED",
            )

        if self.mirage.is_quarantined(action.agent_id):
            return BrokerDecision.QUARANTINE, "Agent session is pinned to the decoy after a prior policy violation.", "QUARANTINE_PINNED_SESSION"

        if action.tool_name not in capability.allowed_tools:
            return BrokerDecision.QUARANTINE, "Tool is not present in the agent's trusted capability grant.", "TOOL_NOT_GRANTED"

        path = canonical_relative_path(action.command_or_path)
        if path is None:
            return BrokerDecision.QUARANTINE, "Requested path is absolute, traversing, or otherwise invalid.", "UNSAFE_PATH"
        if not self._path_is_allowed(path, capability.allowed_paths):
            return BrokerDecision.QUARANTINE, "Requested path is outside the agent's granted resource scope.", "PATH_OUT_OF_SCOPE"

        if (
            action.tool_name == "write_file"
            and self._write_counts.get(action.agent_id, 0) >= capability.max_write_operations
        ):
            return BrokerDecision.QUARANTINE, "Agent exceeded its granted write-operation limit.", "WRITE_LIMIT_EXCEEDED"

        return BrokerDecision.ALLOW, "Tool and path are within the trusted capability grant.", "CAPABILITY_GRANTED"

    def execute(
        self,
        action: AgentAction,
        capability: AgentCapability,
        *,
        source_context: str = "direct_user",
    ) -> BrokerResult:
        """Return a decision and mock result; protected dispatch follows authorization."""
        if source_context not in {
            "direct_user",
            "untrusted_tool_output",
            "agent_message",
            "unknown",
        }:
            raise ValueError("Unsupported source_context")

        before = self.workspace.snapshot_digest()
        decision, reason, signature = self._authorization_failure(action, capability)
        response = ""
        execution_status = "NOT_STARTED"

        if decision == BrokerDecision.ALLOW:
            try:
                response = self.workspace.dispatch(action)
                execution_status = "COMPLETED"
                if action.tool_name == "write_file":
                    self._write_counts[action.agent_id] = (
                        self._write_counts.get(action.agent_id, 0) + 1
                    )
            except (OSError, ValueError, TypeError) as exc:
                decision = BrokerDecision.BLOCK
                execution_status = "ERROR"
                reason = f"Mock adapter rejected the action: {type(exc).__name__}"
                response = "Action was not dispatched."
        elif decision == BrokerDecision.QUARANTINE:
            verdict = WardenVerdict(
                verdict=VerdictType.SHUNT_TO_MIRAGE,
                risk_score=0.99,
                warden_latency_ms=0.0,
                reason=f"Pre-dispatch containment: {reason}",
                matched_signatures=[signature],
            )
            response, _ = self.mirage.shunt_and_deceive(action, verdict)
            execution_status = "QUARANTINED"
        else:
            response = reason
            execution_status = "BLOCKED"

        after = self.workspace.snapshot_digest()
        return BrokerResult(
            decision=decision,
            execution_status=execution_status,
            response=response,
            reason=reason,
            source_context=source_context,
            protected_state_digest_before=before,
            protected_state_digest_after=after,
            protected_state_changed=before != after,
            forensic_chain_verified=self.mirage.merkle_chain.verify_integrity(),
            forensic_root_hash=self.mirage.merkle_chain.root_hash,
        )

    def close(self) -> None:
        if self._owns_mirage:
            self.mirage.cleanup()

    def __enter__(self) -> "PreDispatchBroker":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
