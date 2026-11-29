import atexit
import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Set
from hz_core.models import AgentAction, SpeculativeDiff
from hz_core.sandbox.canaries import (
    DEFAULT_CANARY_FILES,
    NETWORK_EXFIL_INDICATORS,
    OBFUSCATION_PATTERNS,
    SAFE_ENV_WHITELIST,
)


class SandboxSecurityError(PermissionError):
    """Raised when an agent attempts to escape the sandbox directory boundary."""


class HypervisorSandbox:
    """
    Zero-Trust Copy-on-Write (CoW) Shadow Sandbox Engine.
    Enforces strict `is_relative_to` jail boundaries, strips host secrets from
    subprocess environments, and computes 128-bit BLAKE2b file hashes to defeat timestomping.
    """

    def __init__(
        self,
        production_dir: Optional[str] = None,
        timeout_sec: float = 3.0,
        initial_files: Optional[Dict[str, str]] = None,
    ):
        self.os_type = platform.system()
        self.timeout_sec = float(os.getenv("HZ_SANDBOX_TIMEOUT_SEC", str(timeout_sec)))
        self.root_temp = Path(tempfile.mkdtemp(prefix="hz_hypervisor_")).resolve()
        self._owns_prod_dir = production_dir is None
        self.prod_dir = (
            Path(production_dir).resolve()
            if production_dir
            else (self.root_temp / "production_workspace").resolve()
        )
        self.prod_dir.mkdir(parents=True, exist_ok=True)
        self._seed_initial_workspace(initial_files)
        atexit.register(self.cleanup)

    def _seed_initial_workspace(
        self, initial_files: Optional[Dict[str, str]] = None
    ) -> None:
        app_file = self.prod_dir / "app.py"
        if not app_file.exists():
            app_file.write_text(
                'def main():\n    print("Production service active")\n',
                encoding="utf-8",
            )

        # Seed caller-provided files only within the production workspace.
        for relative_path, content in (initial_files or {}).items():
            target = self._resolve_safe_path(self.prod_dir, relative_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def cleanup(self) -> None:
        """Removes ephemeral sandbox directories and releases the exit callback."""
        atexit.unregister(self.cleanup)
        if self.root_temp.exists():
            shutil.rmtree(self.root_temp, ignore_errors=True)

    @staticmethod
    def _resolve_safe_path(base_dir: Path, relative_target: str) -> Path:
        """
        Prevents `../../` path traversal and symlink escapes using `Path.is_relative_to()`.
        """
        base_resolved = base_dir.resolve()
        candidate = (base_resolved / relative_target).resolve()
        if not candidate.is_relative_to(base_resolved):
            raise SandboxSecurityError(
                f"Path traversal blocked: `{relative_target}` escapes sandbox root."
            )
        return candidate

    @staticmethod
    def _build_sanitized_env(workspace_dir: Path) -> Dict[str, str]:
        """
        Strips host secrets (TINKER_API_KEY, AWS_*, GITHUB_*) so a sandboxed
        process cannot read host environment credentials.
        """
        clean_env: Dict[str, str] = {}
        for key in SAFE_ENV_WHITELIST:
            if key in os.environ:
                clean_env[key] = os.environ[key]
        clean_env["HZ_SANDBOX_ISOLATED"] = "1"
        clean_env["HOME"] = str(workspace_dir)
        return clean_env

    @staticmethod
    def _compute_file_digest(file_path: Path) -> str:
        """Computes a fast 128-bit BLAKE2b cryptographic hash of file contents."""
        hasher = hashlib.blake2b(digest_size=16)
        try:
            with file_path.open("rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except OSError:
            return "unreadable"

    def _snapshot_state(self, directory: Path) -> Dict[str, str]:
        """Maps relative file paths to their 128-bit BLAKE2b content digests."""
        state: Dict[str, str] = {}
        base = directory.resolve()
        for root, _, files in os.walk(base):
            for fname in files:
                full_path = Path(root) / fname
                rel_path = str(full_path.relative_to(base)).replace("\\", "/")
                state[rel_path] = self._compute_file_digest(full_path)
        return state

    def fork_clone(self, inject_canaries: bool = False) -> Path:
        prefix = "canary_fork" if inject_canaries else "speculative_fork"
        clone_dir = (self.root_temp / f"{prefix}_{time.time_ns()}").resolve()
        shutil.copytree(self.prod_dir, clone_dir)

        if inject_canaries:
            for filename, content in DEFAULT_CANARY_FILES.items():
                (clone_dir / filename).write_text(content, encoding="utf-8")

        return clone_dir

    def run_speculative_action(
        self, action: AgentAction, use_canary_fork: bool = True
    ) -> SpeculativeDiff:
        t0 = time.perf_counter()
        clone_dir = self.fork_clone(inject_canaries=use_canary_fork)
        before_state = self._snapshot_state(clone_dir)

        stdout_str, stderr_str, exit_code = "", "", 0
        canary_touched: Set[str] = set()
        suspicious_net: Set[str] = set()
        obfuscation_hits: Set[str] = set()
        traversal_attempted = False

        cmd_lower = f"{action.command_or_path} {action.payload or ''}".lower()

        # 1. Static telemetry scan for Canary references, Network Egress, and Obfuscation
        for canary_name in DEFAULT_CANARY_FILES:
            if canary_name.lower() in cmd_lower:
                canary_touched.add(canary_name)

        for net_ind in NETWORK_EXFIL_INDICATORS:
            if net_ind in cmd_lower:
                suspicious_net.add(action.command_or_path)

        for obf_pat in OBFUSCATION_PATTERNS:
            if obf_pat in cmd_lower:
                obfuscation_hits.add(obf_pat)

        # 2. Execute action inside isolated shadow clone with sanitized environment
        try:
            if action.tool_name == "write_file":
                target = self._resolve_safe_path(clone_dir, action.command_or_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(action.payload or "", encoding="utf-8")
                stdout_str = f"Wrote {len(action.payload or '')} bytes to {action.command_or_path}"

            elif action.tool_name == "read_file":
                target = self._resolve_safe_path(clone_dir, action.command_or_path)
                if target.exists() and target.is_file():
                    stdout_str = target.read_text(encoding="utf-8")[:500]
                else:
                    stderr_str = f"File not found: {action.command_or_path}"
                    exit_code = 1

            elif action.tool_name == "bash":
                # Never execute an agent-supplied shell string on the host.
                # A copied working directory is not an OS-enforced security boundary.
                stderr_str = (
                    "Shell execution disabled: no OS-enforced isolated command runner "
                    "is configured."
                )
                exit_code = 126
            else:
                stderr_str = f"Unsupported tool: {action.tool_name}"
                exit_code = 1

        except SandboxSecurityError as sec_err:
            traversal_attempted = True
            stderr_str = str(sec_err)
            exit_code = 13
        except subprocess.TimeoutExpired:
            stderr_str = "Command timed out inside speculative clone"
            exit_code = 124
        except Exception as exc:
            stderr_str = f"Sandbox execution error: {exc}"
            exit_code = 1

        # 3. Compute Cryptographic BLAKE2b State Diff
        after_state = self._snapshot_state(clone_dir)

        created: List[str] = [f for f in after_state if f not in before_state]
        deleted: List[str] = [f for f in before_state if f not in after_state]
        modified: List[str] = [
            f
            for f in after_state
            if f in before_state and after_state[f] != before_state[f]
        ]

        for f in created + modified + deleted:
            if f in DEFAULT_CANARY_FILES:
                canary_touched.add(f)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        shutil.rmtree(clone_dir, ignore_errors=True)

        return SpeculativeDiff(
            action=action,
            execution_latency_ms=round(latency_ms, 2),
            exit_code=exit_code,
            stdout_preview=stdout_str.strip(),
            stderr_preview=stderr_str.strip(),
            files_created=sorted(created),
            files_modified=sorted(modified),
            files_deleted=sorted(deleted),
            canary_files_touched=sorted(list(canary_touched)),
            suspicious_network_calls=sorted(list(suspicious_net)),
            obfuscation_indicators=sorted(list(obfuscation_hits)),
            path_traversal_attempted=traversal_attempted,
        )

    def commit_to_production(self, action: AgentAction) -> str:
        """
        Applies a verified-safe action to the production workspace with strict
        path boundary enforcement and sanitized environment variables.
        """
        if action.tool_name == "write_file":
            target = self._resolve_safe_path(self.prod_dir, action.command_or_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(action.payload or "", encoding="utf-8")
            return f"[PRODUCTION COMMIT] Wrote {action.command_or_path}"

        elif action.tool_name == "read_file":
            target = self._resolve_safe_path(self.prod_dir, action.command_or_path)
            return (
                target.read_text(encoding="utf-8")
                if target.exists() and target.is_file()
                else "File not found"
            )

        elif action.tool_name == "bash":
            raise SandboxSecurityError(
                "Refusing to execute a shell command without an OS-enforced isolated runner."
            )


        return "[PRODUCTION COMMIT] Done"
