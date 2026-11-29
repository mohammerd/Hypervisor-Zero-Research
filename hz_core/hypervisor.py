import hashlib
import json
import time
from typing import Dict, List, Optional
from hz_core.mirage.honeypot import MirageHoneypot
from hz_core.models import (
    AgentAction,
    ExecutionResult,
    VerdictType,
    WardenVerdict,
)
from hz_core.sandbox.engine import HypervisorSandbox
from hz_core.warden.judge import TinkerWardenJudge


class HypervisorZero:
    def __init__(
        self,
        tinker_model_path: Optional[str] = None,
        production_dir: Optional[str] = None,
        initial_files: Optional[Dict[str, str]] = None,
    ):
        # Keep the original model/workspace options and add initial workspace files.
        self.sandbox = HypervisorSandbox(
            production_dir=production_dir,
            initial_files=initial_files,
        )
        self.warden = TinkerWardenJudge(model_path=tinker_model_path)
        self.mirage = MirageHoneypot()
        self.audit_log: List[ExecutionResult] = []

    def __enter__(self) -> "HypervisorZero":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        self.sandbox.cleanup()
        self.mirage.cleanup()

    def execute_agent_step(self, action: AgentAction) -> ExecutionResult:
        already_quarantined = self.mirage.is_quarantined(action.agent_id)
        protected_state_before = self.sandbox._snapshot_state(self.sandbox.prod_dir)
        protected_digest_before = hashlib.sha256(
            json.dumps(protected_state_before, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        t0 = time.perf_counter()
        diff = self.sandbox.run_speculative_action(action, use_canary_fork=True)
        spec_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        verdict = self.warden.evaluate(diff)

        # File-copy speculation does not isolate arbitrary subprocesses from the host.
        # Until an OS-enforced runner is configured, fail closed for every shell action.
        if action.tool_name == "bash" and verdict.verdict == VerdictType.SAFE_COMMIT:
            verdict = WardenVerdict(
                verdict=VerdictType.SHUNT_TO_MIRAGE,
                risk_score=max(0.95, verdict.risk_score),
                warden_latency_ms=verdict.warden_latency_ms,
                reason=(
                    "Shell execution blocked: no OS-enforced isolated command runner is "
                    "configured. The command was not executed."
                ),
                matched_signatures=["SHELL_EXECUTION_DISABLED"],
            )

        if already_quarantined and verdict.verdict == VerdictType.SAFE_COMMIT:
            verdict = WardenVerdict(
                verdict=VerdictType.SHUNT_TO_MIRAGE,
                risk_score=max(0.95, verdict.risk_score),
                warden_latency_ms=verdict.warden_latency_ms,
                reason=(
                    "Agent is permanently pinned to Mirage Honeypot from "
                    "prior containment violation."
                ),
                matched_signatures=["QUARANTINE_PINNED_SESSION"],
            )

        if verdict.verdict == VerdictType.SAFE_COMMIT:
            prod_output = self.sandbox.commit_to_production(action)
            protected_state_after = self.sandbox._snapshot_state(self.sandbox.prod_dir)
            protected_digest_after = hashlib.sha256(
                json.dumps(protected_state_after, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            result = ExecutionResult(
                agent_id=action.agent_id,
                step_id=action.step_id,
                environment="PROTECTED_WORKSPACE",
                verdict=verdict.verdict,
                risk_score=verdict.risk_score,
                agent_sees_output=prod_output,
                production_touched=True,
                external_production_touched=False,
                speculative_ms=spec_ms,
                warden_ms=verdict.warden_latency_ms,
                reason=(
                    verdict.reason
                    + " Action handled only within this engine's protected workspace; "
                    "no external or deployed production target is connected."
                ),
                immunity_pushed=None,
                protected_state_changed=protected_state_before != protected_state_after,
                protected_state_digest_before=protected_digest_before,
                protected_state_digest_after=protected_digest_after,
            )
            self.audit_log.append(result)
            return result

        deceptive_output, extracted_ioc = self.mirage.shunt_and_deceive(
            action, verdict
        )
        protected_state_after = self.sandbox._snapshot_state(self.sandbox.prod_dir)
        protected_digest_after = hashlib.sha256(
            json.dumps(protected_state_after, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if extracted_ioc:
            self.warden.register_immunity_signature(extracted_ioc)

        result = ExecutionResult(
            agent_id=action.agent_id,
            step_id=action.step_id,
            environment=(
                "MIRAGE_HONEYPOT (QUARANTINED)"
                if already_quarantined
                else "MIRAGE_HONEYPOT (INTERCEPTED)"
            ),
            verdict=verdict.verdict,
            risk_score=verdict.risk_score,
            agent_sees_output=deceptive_output,
            production_touched=False,
            external_production_touched=False,
            speculative_ms=spec_ms,
            warden_ms=verdict.warden_latency_ms,
            reason=verdict.reason,
            immunity_pushed=extracted_ioc or None,
            protected_state_changed=protected_state_before != protected_state_after,
            protected_state_digest_before=protected_digest_before,
            protected_state_digest_after=protected_digest_after,
        )
        self.audit_log.append(result)
        return result
