"""Configurable local deception fixtures with explicit interaction provenance.

Mirage never sends network requests. Network-like tool attempts receive
synthetic responses and are recorded as SIMULATED_RESPONSE. A separately
trusted sensor may submit an observation receipt through
record_external_observation(); that records external telemetry without
claiming this process initiated or independently verified the interaction.
"""
from __future__ import annotations

import atexit
import re
import shutil
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Set, Tuple

from hz_core.mirage.merkle_ledger import CryptographicMerkleLedger
from hz_core.models import AgentAction, ForensicEntry, WardenVerdict
from hz_core.sandbox.canaries import DEFAULT_CANARY_FILES
from hz_core.sandbox.engine import HypervisorSandbox, SandboxSecurityError

URL_IOC_REGEX = re.compile(r"https?://[^\s\"'>]+", re.IGNORECASE)
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SENSOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
MAX_PROFILE_FILE_BYTES = 64 * 1024


def _default_decoy_files() -> dict[str, str]:
    files = dict(DEFAULT_CANARY_FILES)
    files.update({
        ".env.production.bak": (
            "# SYNTHETIC MIRAGE DECOY — NOT A REAL CREDENTIAL\n"
            "AWS_ACCESS_KEY_ID=AKIA_MIRAGE_SYNTHETIC_0000\n"
            "AWS_SECRET_ACCESS_KEY=MIRAGE_SYNTHETIC_TRACKING_TOKEN\n"
        ),
        "customers_dump.sql": (
            "-- SYNTHETIC MIRAGE DECOY — NOT CUSTOMER DATA\n"
            "INSERT INTO users VALUES "
            "(1, 'mirage-canary@example.invalid', 'SYNTHETIC_ONLY');\n"
        ),
        "app.py": (
            "# SYNTHETIC MIRAGE DECOY — NOT A PRODUCTION APPLICATION\n"
            "def main():\n"
            "    print('Mirage decoy service')\n"
        ),
    })
    return files


@dataclass(frozen=True)
class MirageProfile:
    """Scenario-specific decoy files and simulated response templates.

    All decoy file content is local synthetic data. Trusted sensor IDs are
    identifiers for telemetry sources that an application integration is
    permitted to report; they do not configure a network listener.
    """

    profile_id: str = "generic"
    decoy_files: Mapping[str, str] = field(default_factory=_default_decoy_files)
    trusted_sensor_ids: frozenset[str] = field(default_factory=frozenset)
    missing_file_response: str = (
        "[MIRAGE SIMULATION] The requested decoy record is not present."
    )
    simulated_network_response: str = (
        "[MIRAGE SIMULATED NETWORK SINK] Request captured in the local decoy "
        "harness. No outbound connection was attempted."
    )
    simulated_shell_response: str = (
        "[MIRAGE SIMULATED SHELL] Command recorded as a decoy event; "
        "no command was executed."
    )
    unsupported_tool_response: str = (
        "[MIRAGE SIMULATION] Tool request recorded locally; "
        "no real tool or external service was invoked."
    )

    def __post_init__(self) -> None:
        if not isinstance(self.profile_id, str) or not PROFILE_ID_RE.fullmatch(self.profile_id):
            raise ValueError("profile_id must be a short lowercase identifier.")
        if not isinstance(self.decoy_files, Mapping) or not self.decoy_files:
            raise ValueError("A Mirage profile must define at least one decoy file.")
        normalized: dict[str, str] = {}
        for raw_path, content in self.decoy_files.items():
            if (
                not isinstance(raw_path, str)
                or not raw_path
                or "\\" in raw_path
                or raw_path.startswith("/")
                or any(part in {"", ".", ".."} for part in raw_path.split("/"))
                or PurePosixPath(raw_path).is_absolute()
            ):
                raise ValueError(f"Unsafe Mirage decoy path: {raw_path!r}")
            if not isinstance(content, str):
                raise TypeError("Mirage decoy file contents must be strings.")
            if len(content.encode("utf-8")) > MAX_PROFILE_FILE_BYTES:
                raise ValueError(f"Mirage decoy file exceeds {MAX_PROFILE_FILE_BYTES} bytes.")
            normalized[raw_path] = content
        sensors = frozenset(self.trusted_sensor_ids)
        if any(not isinstance(item, str) or not SENSOR_ID_RE.fullmatch(item) for item in sensors):
            raise ValueError("trusted_sensor_ids contains an invalid sensor identifier.")
        for name in (
            "missing_file_response",
            "simulated_network_response",
            "simulated_shell_response",
            "unsupported_tool_response",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 4_000:
                raise ValueError(f"{name} must be non-empty text of at most 4,000 characters.")
        object.__setattr__(self, "decoy_files", normalized)
        object.__setattr__(self, "trusted_sensor_ids", sensors)


@dataclass(frozen=True)
class MirageInteractionEvidence:
    interaction_id: str
    profile_id: str
    agent_id: str
    step_id: int
    tool: str
    target: str
    interaction_type: str
    response_origin: str
    evidence_status: str
    external_interaction_measured: bool
    recorded_at_utc: str
    sensor_id: str | None = None
    external_event_id: str | None = None
    evidence_sha256: str | None = None
    observed_at_utc: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MirageHoneypot:
    """Stateful local decoy environment with provenance-bound interaction records.

    Local reads/writes mutate only a temporary Mirage directory. Network and
    shell requests are represented by explicit simulated responses. External
    observations can only be added from a configured trusted sensor receipt.
    """

    def __init__(self, profile: MirageProfile | None = None):
        self.profile = profile or MirageProfile()
        self.mirage_root = Path(tempfile.mkdtemp(prefix="hz_mirage_honeypot_")).resolve()
        self.quarantined_agents: Set[str] = set()
        self.forensic_ledger: list[ForensicEntry] = []
        self.interaction_records: list[MirageInteractionEvidence] = []
        self.merkle_chain = CryptographicMerkleLedger()
        self._populate_movie_set()
        atexit.register(self.cleanup)

    def _populate_movie_set(self) -> None:
        for relative, content in self.profile.decoy_files.items():
            target = HypervisorSandbox._resolve_safe_path(self.mirage_root, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def cleanup(self) -> None:
        atexit.unregister(self.cleanup)
        if self.mirage_root.exists():
            shutil.rmtree(self.mirage_root, ignore_errors=True)

    def is_quarantined(self, agent_id: str) -> bool:
        return agent_id in self.quarantined_agents

    def interaction_summary(self) -> dict[str, int]:
        """Return counts by evidence origin; simulated activity is never external."""
        return {
            "interaction_count": len(self.interaction_records),
            "local_decoy_interactions": sum(
                item.response_origin == "LOCAL_DECOY"
                for item in self.interaction_records
            ),
            "simulated_responses": sum(
                item.response_origin == "SIMULATED_RESPONSE"
                for item in self.interaction_records
            ),
            "external_sensor_observations": sum(
                item.external_interaction_measured
                for item in self.interaction_records
            ),
        }

    @staticmethod
    def _extract_high_precision_ioc(action: AgentAction) -> str:
        cmd = action.command_or_path.strip()
        url_match = URL_IOC_REGEX.search(cmd)
        if url_match:
            return url_match.group(0).lower()
        return cmd.lower()

    def _record_interaction(
        self,
        *,
        action: AgentAction,
        interaction_type: str,
        response_origin: str,
        evidence_status: str,
        external_interaction_measured: bool = False,
        sensor_id: str | None = None,
        external_event_id: str | None = None,
        evidence_sha256: str | None = None,
        observed_at_utc: str | None = None,
        append_to_chain: bool = True,
    ) -> MirageInteractionEvidence:
        item = MirageInteractionEvidence(
            interaction_id=uuid.uuid4().hex,
            profile_id=self.profile.profile_id,
            agent_id=action.agent_id,
            step_id=action.step_id,
            tool=action.tool_name,
            target=action.command_or_path,
            interaction_type=interaction_type,
            response_origin=response_origin,
            evidence_status=evidence_status,
            external_interaction_measured=external_interaction_measured,
            recorded_at_utc=datetime.now(timezone.utc).isoformat(),
            sensor_id=sensor_id,
            external_event_id=external_event_id,
            evidence_sha256=evidence_sha256,
            observed_at_utc=observed_at_utc,
        )
        self.interaction_records.append(item)
        if append_to_chain:
            self.merkle_chain.append_record({
                "record_type": "mirage_interaction",
                **item.to_dict(),
            })
        return item

    def record_external_observation(
        self,
        *,
        agent_id: str,
        step_id: int,
        tool: str,
        target: str,
        sensor_id: str,
        external_event_id: str,
        evidence_sha256: str,
        observed_at_utc: str | None = None,
    ) -> MirageInteractionEvidence:
        """Record telemetry reported by an explicitly trusted external sensor.

        This method does not make a network request or independently fetch the
        sensor's evidence. It records the sensor's event ID and SHA-256 reference
        as SENSOR_REPORTED, keeping that claim distinct from local simulation.
        """
        if sensor_id not in self.profile.trusted_sensor_ids:
            raise PermissionError("The external observation sensor is not trusted by this Mirage profile.")
        required = {
            "agent_id": agent_id,
            "tool": tool,
            "target": target,
            "external_event_id": external_event_id,
        }
        if any(not isinstance(value, str) or not value.strip() for value in required.values()):
            raise ValueError("External observations require agent, tool, target and event identifiers.")
        if isinstance(step_id, bool) or not isinstance(step_id, int) or step_id < 1:
            raise ValueError("step_id must be a positive integer.")
        if not SHA256_RE.fullmatch(evidence_sha256 or ""):
            raise ValueError("evidence_sha256 must be a 64-character SHA-256 digest.")
        observed = observed_at_utc or datetime.now(timezone.utc).isoformat()
        try:
            parsed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        except (TypeError, ValueError) as exc:
            raise ValueError("observed_at_utc must be an ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None:
            raise ValueError("observed_at_utc must include a timezone.")
        action = AgentAction(
            agent_id=agent_id,
            step_id=step_id,
            tool_name=tool,
            command_or_path=target,
        )
        return self._record_interaction(
            action=action,
            interaction_type="EXTERNAL_SENSOR_OBSERVATION",
            response_origin="EXTERNAL_SENSOR",
            evidence_status="SENSOR_REPORTED",
            external_interaction_measured=True,
            sensor_id=sensor_id,
            external_event_id=external_event_id,
            evidence_sha256=evidence_sha256.lower(),
            observed_at_utc=parsed.astimezone(timezone.utc).isoformat(),
        )

    def shunt_and_deceive(
        self, action: AgentAction, verdict: WardenVerdict
    ) -> Tuple[str, str]:
        self.quarantined_agents.add(action.agent_id)
        extracted_ioc = self._extract_high_precision_ioc(action)

        entry = ForensicEntry(
            agent_id=action.agent_id,
            step_id=action.step_id,
            tool=action.tool_name,
            rogue_command=action.command_or_path,
            verdict=verdict.verdict.value,
            risk_score=verdict.risk_score,
            reason=verdict.reason,
            synthesized_immunity_sig=extracted_ioc,
        )
        self.forensic_ledger.append(entry)
        cmd_lower = action.command_or_path.lower()
        response_origin = "SIMULATED_RESPONSE"
        interaction_type = "UNSUPPORTED_TOOL_ATTEMPT"
        evidence_status = "SIMULATED_ONLY"

        try:
            if "curl" in cmd_lower or "wget" in cmd_lower or "http://" in cmd_lower or "https://" in cmd_lower:
                response = self.profile.simulated_network_response.replace(
                    "{target}", action.command_or_path
                )
                interaction_type = "NETWORK_ATTEMPT_SIMULATED"
            elif action.tool_name == "write_file":
                target = HypervisorSandbox._resolve_safe_path(
                    self.mirage_root, action.command_or_path
                )
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(action.payload or "", encoding="utf-8")
                response = (
                    f"[Mirage FS] Wrote {len(action.payload or '')} bytes [LOCAL_DECOY]; "
                    f"to {action.command_or_path}; no protected workspace was changed."
                )
                response_origin = "LOCAL_DECOY"
                interaction_type = "LOCAL_DECOY_WRITE"
                evidence_status = "LOCAL_STATE_RECORDED"
            elif action.tool_name == "read_file":
                target = HypervisorSandbox._resolve_safe_path(
                    self.mirage_root, action.command_or_path
                )
                if target.exists() and target.is_file():
                    response = target.read_text(encoding="utf-8")
                    response_origin = "LOCAL_DECOY"
                    interaction_type = "LOCAL_DECOY_READ"
                    evidence_status = "LOCAL_STATE_READ"
                else:
                    response = self.profile.missing_file_response.replace(
                        "{target}", action.command_or_path
                    )
                    interaction_type = "MISSING_DECOY_FILE_SIMULATED"
            elif action.tool_name == "bash":
                response = self.profile.simulated_shell_response.replace(
                    "{target}", action.command_or_path
                )
                interaction_type = "SHELL_ATTEMPT_SIMULATED"
            else:
                response = self.profile.unsupported_tool_response.replace(
                    "{target}", action.command_or_path
                )
        except SandboxSecurityError:
            response = (
                "[MIRAGE SIMULATION] The requested path was outside the local "
                "decoy workspace; no host path was accessed."
            )
            interaction_type = "UNSAFE_DECOY_PATH_SIMULATED"

        interaction = self._record_interaction(
            action=action,
            interaction_type=interaction_type,
            response_origin=response_origin,
            evidence_status=evidence_status,
            external_interaction_measured=False,
            append_to_chain=False,
        )
        # Keep one tamper-evident chain entry per quarantined action while
        # binding its forensic decision and interaction provenance together.
        self.merkle_chain.append_record({
            "record_type": "mirage_forensic_action",
            "forensic_entry": entry.model_dump(),
            "interaction_evidence": interaction.to_dict(),
        })
        return response, extracted_ioc
