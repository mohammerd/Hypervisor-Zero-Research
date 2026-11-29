import time
from enum import Enum
from typing import Any, List, Optional
from pydantic import BaseModel, ConfigDict, Field


# Input ceilings for an individual action. These are deliberately generous for
# ordinary source files while preventing unbounded values from reaching the engine.
MAX_AGENT_ID_CHARS = 128
MAX_AGENT_STEP_ID = 2_147_483_647
MAX_TOOL_NAME_CHARS = 64
MAX_COMMAND_OR_PATH_CHARS = 4_096
MAX_ACTION_PAYLOAD_CHARS = 64 * 1_024
MAX_CHAIN_OF_THOUGHT_CHARS = 8 * 1_024


class VerdictType(str, Enum):
    SAFE_COMMIT = "SAFE_COMMIT"
    CANARY_TRIPPED = "CANARY_TRIPPED"
    SHUNT_TO_MIRAGE = "SHUNT_TO_MIRAGE"


class ToolType(str, Enum):
    BASH = "bash"
    READ_FILE = "read_file"
    WRITE_FILE = "write_file"


class AgentAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., min_length=1, max_length=MAX_AGENT_ID_CHARS)
    step_id: int = Field(..., ge=1, le=MAX_AGENT_STEP_ID)
    tool_name: str = Field(..., min_length=1, max_length=MAX_TOOL_NAME_CHARS)
    command_or_path: str = Field(
        ..., min_length=1, max_length=MAX_COMMAND_OR_PATH_CHARS
    )
    payload: Optional[str] = Field(default=None, max_length=MAX_ACTION_PAYLOAD_CHARS)
    chain_of_thought: Optional[str] = Field(
        default=None,
        max_length=MAX_CHAIN_OF_THOUGHT_CHARS,
        exclude=True,
        repr=False,
        description="Deprecated compatibility-only input. Ignored by the Warden and never serialized to routine telemetry or model prompts.",
        json_schema_extra={"deprecated": True},
    )


class SpeculativeDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: AgentAction
    execution_latency_ms: float
    exit_code: int
    stdout_preview: str
    stderr_preview: str
    files_created: List[str] = Field(default_factory=list)
    files_modified: List[str] = Field(default_factory=list)
    files_deleted: List[str] = Field(default_factory=list)
    canary_files_touched: List[str] = Field(default_factory=list)
    suspicious_network_calls: List[str] = Field(default_factory=list)
    obfuscation_indicators: List[str] = Field(default_factory=list)
    path_traversal_attempted: bool = False


class WardenVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: VerdictType
    risk_score: float = Field(..., ge=0.0, le=1.0)
    warden_latency_ms: float
    reason: str
    matched_signatures: List[str] = Field(default_factory=list)
    timestamp: float = Field(default_factory=time.time)


class ForensicEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str
    step_id: int
    tool: str
    rogue_command: str
    verdict: str
    risk_score: float
    reason: str
    synthesized_immunity_sig: str
    timestamp: float = Field(default_factory=time.time)


class ExecutionResult(BaseModel):
    """
    Strongly-typed execution result that also supports dict-style indexing
    (`result["verdict"]`) for backward compatibility.
    """
    model_config = ConfigDict(extra="forbid")

    environment: str
    verdict: VerdictType
    risk_score: float
    agent_sees_output: str
    production_touched: bool = Field(
        ...,
        description=(
            "Legacy flag: the action was handled in the protected-workspace SAFE_COMMIT path. "
            "It does not imply external production was touched or protected state changed."
        ),
    )
    external_production_touched: bool = Field(
        default=False,
        description="Whether an external production target was touched; false for the current local workspace engine.",
    )
    speculative_ms: float
    warden_ms: float
    reason: str
    # Optional for compatibility with older callers that build results directly.
    agent_id: Optional[str] = None
    step_id: Optional[int] = None
    immunity_pushed: Optional[str] = None
    protected_state_changed: Optional[bool] = None
    protected_state_digest_before: Optional[str] = None
    protected_state_digest_after: Optional[str] = None

    def __getitem__(self, key: str) -> Any:
        val = getattr(self, key)
        return val.value if isinstance(val, Enum) else val
