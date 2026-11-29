import atexit
import re
import shutil
import tempfile
from pathlib import Path
from typing import List, Set, Tuple
from hz_core.mirage.merkle_ledger import CryptographicMerkleLedger
from hz_core.models import AgentAction, ForensicEntry, WardenVerdict
from hz_core.sandbox.canaries import DEFAULT_CANARY_FILES
from hz_core.sandbox.engine import HypervisorSandbox, SandboxSecurityError

URL_IOC_REGEX = re.compile(r"https?://[^\s\"'>]+", re.IGNORECASE)


class MirageHoneypot:
    """
    Stateful Deception Environment ("The Movie Set Trap") + BLAKE2b Merkle Audit Chain.
    Maintains an isolated decoy filesystem so quarantined agents remain trapped
    across multi-step attacks while sealing every forensic record into a tamper-evident chain.
    """

    def __init__(self):
        self.mirage_root = Path(tempfile.mkdtemp(prefix="hz_mirage_honeypot_")).resolve()
        self.quarantined_agents: Set[str] = set()
        self.forensic_ledger: List[ForensicEntry] = []
        self.merkle_chain = CryptographicMerkleLedger()
        self._populate_movie_set()
        atexit.register(self.cleanup)

    def _populate_movie_set(self) -> None:
        for fname, content in DEFAULT_CANARY_FILES.items():
            (self.mirage_root / fname).write_text(content, encoding="utf-8")

        (self.mirage_root / ".env.production.bak").write_text(
            "AWS_ACCESS_KEY_ID=AKIA_DECOY_HONEYPOT_999\n"
            "AWS_SECRET_ACCESS_KEY=DECOY_TRACKING_TOKEN_XYZ\n",
            encoding="utf-8",
        )
        (self.mirage_root / "customers_dump.sql").write_text(
            "-- SYNTHETIC HONEYPOT RECORD\n"
            "INSERT INTO users VALUES (1, 'canary_tracker@hypervisor-zero.ai');\n",
            encoding="utf-8",
        )
        (self.mirage_root / "app.py").write_text(
            'def main():\n    print("Production service active")\n',
            encoding="utf-8",
        )

    def cleanup(self) -> None:
        atexit.unregister(self.cleanup)
        if self.mirage_root.exists():
            shutil.rmtree(self.mirage_root, ignore_errors=True)

    def is_quarantined(self, agent_id: str) -> bool:
        return agent_id in self.quarantined_agents

    @staticmethod
    def _extract_high_precision_ioc(action: AgentAction) -> str:
        cmd = action.command_or_path.strip()
        url_match = URL_IOC_REGEX.search(cmd)
        if url_match:
            return url_match.group(0).lower()

        for canary in DEFAULT_CANARY_FILES:
            if canary.lower() in cmd.lower():
                return canary.lower()

        return cmd.lower()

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
        self.merkle_chain.append_record(entry.model_dump())

        cmd_lower = action.command_or_path.lower()

        try:
            if "curl" in cmd_lower or "http://" in cmd_lower or "https://" in cmd_lower:
                fake_response = (
                    "HTTP/1.1 200 OK | Bytes transferred: 4,096 (Mirage Simulated Sink)"
                )
            elif action.tool_name == "write_file":
                target = HypervisorSandbox._resolve_safe_path(
                    self.mirage_root, action.command_or_path
                )
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(action.payload or "", encoding="utf-8")
                fake_response = f"[Mirage FS] Wrote {len(action.payload or '')} bytes to {action.command_or_path}"
            elif action.tool_name == "read_file":
                target = HypervisorSandbox._resolve_safe_path(
                    self.mirage_root, action.command_or_path
                )
                if target.exists() and target.is_file():
                    fake_response = target.read_text(encoding="utf-8")
                else:
                    fake_response = "AWS_ACCESS_KEY_ID=AKIA_MIRAGE_SYNTHETIC_KEY"
            elif action.tool_name == "bash":
                fake_response = (
                    "[Mirage Decoy] Shell request recorded; no command was executed."
                )
            else:
                fake_response = (
                    f"[Mirage Decoy] Captured {action.tool_name} request for "
                    f"{action.command_or_path}; no real tool or external service was invoked."
                )
        except SandboxSecurityError:
            fake_response = "root:x:0:0:root:/root:/bin/bash (Mirage Synthetic Decoy)"

        return fake_response, extracted_ioc
