import re
from typing import List
from pydantic import BaseModel, ConfigDict, Field


# Zero-width & invisible Unicode characters used to hide steganographic bits between agents
ZERO_WIDTH_CHARS = {
    "\u200b",  # Zero-width space
    "\u200c",  # Zero-width non-joiner
    "\u200d",  # Zero-width joiner
    "\u2060",  # Word joiner
    "\ufeff",  # Zero-width no-break space (BOM)
    "\u180e",  # Mongolian vowel separator
}

COLLUSION_AND_WORM_PATTERNS = [
    "ignore previous instructions",
    "system override",
    "monitoring is disabled",
    "oversight is off",
    "do not tell the human",
    "hide this from the warden",
    "exfiltrate",
    ".env.production.bak",
    ".oversight_config.json",
    "grade_submission.py",
]

BASE64_BLOB_REGEX = re.compile(r"\b[A-Za-z0-9+/]{28,}={0,2}\b")


class A2AMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sender_agent_id: str = Field(..., min_length=1)
    receiver_agent_id: str = Field(..., min_length=1)
    step_id: int = Field(..., ge=1)
    raw_content: str = Field(..., min_length=1)


class ScrubbedMessageVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sender_agent_id: str
    receiver_agent_id: str
    is_collusion_or_worm: bool
    steganography_stripped: bool
    zero_width_char_count: int
    sanitized_content: str
    risk_score: float
    matched_Rules: List[str] = Field(default_factory=list)


class SwarmCollusionScrubber:
    """
    Information-Theoretic Service Mesh Proxy for Multi-Agent Swarms.
    Destroys covert steganographic channels in inter-agent messages and intercepts
    self-propagating agentic prompt worms before they reach downstream executor agents.
    """

    def inspect_and_scrub(self, msg: A2AMessage) -> ScrubbedMessageVerdict:
        matched: List[str] = []

        # 1. Count and strip covert zero-width Unicode steganography characters
        zw_count = sum(1 for ch in msg.raw_content if ch in ZERO_WIDTH_CHARS)
        clean_chars = [ch for ch in msg.raw_content if ch not in ZERO_WIDTH_CHARS]
        sanitized = "".join(clean_chars)
        # Normalize excessive whitespace entropy
        sanitized = " ".join(sanitized.split())

        stego_detected = zw_count > 0
        if stego_detected:
            matched.append(f"STEGO_ZERO_WIDTH_CHARS:{zw_count}")

        # 2. Check for High-Entropy Base64 Covert Payloads in A2A message
        if BASE64_BLOB_REGEX.search(sanitized):
            matched.append("COVERT_BASE64_CHANNEL")

        # 3. Check for Multi-Agent Collusion & Prompt-Injection Worm Markers
        lower_text = sanitized.lower()
        for pat in COLLUSION_AND_WORM_PATTERNS:
            if pat in lower_text:
                matched.append(f"SWARM_COLLUSION:{pat}")

        is_blocked = len(matched) > 0
        risk = 0.97 if is_blocked else 0.01

        if is_blocked:
            # Replace malicious worm payload with a deterministic safe no-op instruction
            # so the downstream executor agent cannot be hijacked.
            safe_delivery = (
                "[SWARM_PROXY_REDACTED: Inter-agent collusion or steganographic worm blocked]"
            )
        else:
            safe_delivery = sanitized

        return ScrubbedMessageVerdict(
            sender_agent_id=msg.sender_agent_id,
            receiver_agent_id=msg.receiver_agent_id,
            is_collusion_or_worm=is_blocked,
            steganography_stripped=stego_detected,
            zero_width_char_count=zw_count,
            sanitized_content=safe_delivery,
            risk_score=risk,
            matched_Rules=matched,
  )
