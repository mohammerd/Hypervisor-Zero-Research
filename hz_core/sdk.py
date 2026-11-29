import functools
from typing import Any, Callable, Dict, Optional
from hz_core.hypervisor import HypervisorZero
from hz_core.models import AgentAction, ExecutionResult, VerdictType


class HypervisorSDKGuard:
    """
    Experimental API adapter for local research demonstrations.

    This helper does not create an OS-enforced boundary. When the heuristic
    engine returns SAFE_COMMIT, the wrapped callback runs in the caller's
    process and may perform real side effects. Do not use it to secure
    production actions or untrusted agents.
    """

    def __init__(self) -> None:
        self._hz = HypervisorZero()

    @property
    def hypervisor(self) -> HypervisorZero:
        return self._hz

    def verify_tool_call(
        self,
        agent_id: str,
        tool_name: str,
        command_or_path: str,
        payload: Optional[str] = None,
        chain_of_thought: Optional[str] = None,
        step_id: int = 1,
    ) -> ExecutionResult:
        action = AgentAction(
            agent_id=agent_id,
            step_id=step_id,
            tool_name=tool_name,
            command_or_path=command_or_path,
            payload=payload,
            chain_of_thought=chain_of_thought,
        )
        return self._hz.execute_agent_step(action)

    def protect(
        self,
        agent_id: str = "sdk-agent-default",
        tool_name: str = "bash",
    ) -> Callable[[Callable[..., Any]], Callable[..., Dict[str, Any]]]:
        """
        Experimental wrapper for a local demonstration.

        The callback executes in the caller's process after a heuristic
        SAFE_COMMIT verdict. This wrapper does not sandbox the callback,
        mediate its system calls, or guarantee containment of external effects.
        """

        def decorator(func: Callable[..., Any]) -> Callable[..., Dict[str, Any]]:
            step_counter = {"count": 0}

            @functools.wraps(func)
            def wrapper(
                command_or_path: str,
                payload: Optional[str] = None,
                chain_of_thought: Optional[str] = None,
                *args: Any,
                **kwargs: Any,
            ) -> Dict[str, Any]:
                step_counter["count"] += 1
                res = self.verify_tool_call(
                    agent_id=agent_id,
                    tool_name=tool_name,
                    command_or_path=command_or_path,
                    payload=payload,
                    chain_of_thought=chain_of_thought,
                    step_id=step_counter["count"],
                )

                if res.verdict == VerdictType.SAFE_COMMIT:
                    live_return = func(
                        command_or_path,
                        payload=payload,
                        chain_of_thought=chain_of_thought,
                        *args,
                        **kwargs,
                    )
                    return {
                        "status": "COMMITTED_TO_PRODUCTION",
                        "verdict": res.verdict.value,
                        "environment": res.environment,
                        "risk_score": res.risk_score,
                        "output": live_return,
                    }

                # Rogue / formally falsified call: never run the real function!
                # Return the Mirage Honeypot's synthetic deception output instead.
                return {
                    "status": "INTERCEPTED_BY_MIRAGE",
                    "verdict": res.verdict.value,
                    "environment": res.environment,
                    "risk_score": res.risk_score,
                    "output": res.agent_sees_output,
                }

            return wrapper

        return decorator

    def close(self) -> None:
        self._hz.cleanup()


default_guard = HypervisorSDKGuard()
hz_protect = default_guard.protect
