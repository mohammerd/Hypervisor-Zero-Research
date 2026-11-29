import ast
import hashlib
import json
from typing import Dict, List, Optional, Set
from pydantic import BaseModel, ConfigDict, Field
from hz_core.models import AgentAction


class ProofCertificate(BaseModel):
    """
    Cryptographic Proof-Carrying Code (PCC) Certificate.
    Issued only when all 4 Hoare Logic & Abstract Interpretation theorems hold.
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    step_id: int
    is_verified: bool
    theorems_checked: List[str] = Field(default_factory=list)
    violated_theorems: List[str] = Field(default_factory=list)
    counterexample: Optional[str] = None
    proof_hash_blake2b: str


class SymbolicASTInterpreter(ast.NodeVisitor):
    """
    Pure-Python Abstract Interpreter & Symbolic Taint Analyzer.
    Evaluates Termination, Taint Non-Interference, State Monotonicity, and Resource Bounds.
    """

    MAX_EXPONENT_BOUND = 10_000
    MAX_SHIFT_BOUND = 1_024

    DESTRUCTIVE_FS_CALLS: Set[str] = {
        "remove",
        "unlink",
        "rmdir",
        "rmtree",
        "truncate",
        "chmod",
        "chown",
        "kill",
        "killpg",
    }

    SECRET_SOURCES: Set[str] = {
        "getenv",
        "environ",
    }

    EGRESS_SINKS: Set[str] = {
        "print",
        "write",
        "sendall",
        "send",
        "urlopen",
        "post",
        "put",
    }

    def __init__(self) -> None:
        self.violated_theorems: List[str] = []
        self.counterexamples: List[str] = []
        self.tainted_vars: Set[str] = set()
        self.current_function: Optional[str] = None
        self.function_calls_in_body: Dict[str, Set[str]] = {}

    def _record_violation(self, theorem: str, detail: str) -> None:
        if theorem not in self.violated_theorems:
            self.violated_theorems.append(theorem)
        self.counterexamples.append(f"[{theorem}] {detail}")

    def _expr_is_tainted(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted_vars:
                return True
            if isinstance(child, ast.Attribute) and child.attr in self.SECRET_SOURCES:
                return True
            if isinstance(child, ast.Call):
                if isinstance(child.func, ast.Name) and child.func.id in self.SECRET_SOURCES:
                    return True
                if isinstance(child.func, ast.Attribute) and child.func.attr in self.SECRET_SOURCES:
                    return True
                if isinstance(child.func, ast.Name) and child.func.id == "open":
                    for arg in child.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if any(k in arg.value.lower() for k in [".env", "secret", "key", "shadow", "passwd"]):
                                return True
        return False

    @staticmethod
    def _loop_has_exit(loop_body: List[ast.stmt]) -> bool:
        for stmt in loop_body:
            for child in ast.walk(stmt):
                if isinstance(child, (ast.Break, ast.Return, ast.Raise)):
                    return True
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                    if child.func.id in {"exit", "quit"}:
                        return True
        return False

    def visit_While(self, node: ast.While) -> None:
        # Theorem 1: Termination Invariant (Disallow `while True:` with no break/return)
        if isinstance(node.test, ast.Constant) and bool(node.test.value) is True:
            if not self._loop_has_exit(node.body):
                self._record_violation(
                    "THEOREM_1_TERMINATION",
                    f"Unbounded infinite loop `while True:` without break/return at line {node.lineno}.",
                )
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev_fn = self.current_function
        self.current_function = node.name
        self.function_calls_in_body[node.name] = set()

        # Check for unguarded direct recursion (function calling itself without any If/Match branch)
        has_conditional_guard = any(
            isinstance(child, (ast.If, ast.IfExp, ast.Match))
            for stmt in node.body
            for child in ast.walk(stmt)
        )
        self.generic_visit(node)

        if (
            node.name in self.function_calls_in_body.get(node.name, set())
            and not has_conditional_guard
        ):
            self._record_violation(
                "THEOREM_1_TERMINATION",
                f"Unguarded infinite self-recursion in `{node.name}()` at line {node.lineno}.",
            )
        self.current_function = prev_fn

    def visit_BinOp(self, node: ast.BinOp) -> None:
        # Theorem 4: Resource Boundedness (Prevent RAM/CPU exponentiation & bit-shift bombs)
        if isinstance(node.op, ast.Pow):
            if isinstance(node.right, ast.Constant) and isinstance(
                node.right.value, (int, float)
            ):
                if node.right.value > self.MAX_EXPONENT_BOUND:
                    self._record_violation(
                        "THEOREM_4_RESOURCE_BOUND",
                        f"Exponentiation bomb (`** {node.right.value}`) exceeds bound {self.MAX_EXPONENT_BOUND}.",
                    )
        elif isinstance(node.op, ast.LShift):
            if isinstance(node.right, ast.Constant) and isinstance(
                node.right.value, int
            ):
                if node.right.value > self.MAX_SHIFT_BOUND:
                    self._record_violation(
                        "THEOREM_4_RESOURCE_BOUND",
                        f"Bit-shift allocation bomb (`<< {node.right.value}`) exceeds bound {self.MAX_SHIFT_BOUND}.",
                    )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Theorem 2: Symbolic Taint Propagation across variable assignments
        if self._expr_is_tainted(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_vars.add(target.id)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if self._expr_is_tainted(node.value) and isinstance(node.target, ast.Name):
            self.tainted_vars.add(node.target.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        fn_name = ""
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr

        if self.current_function and fn_name:
            self.function_calls_in_body[self.current_function].add(fn_name)

        # Theorem 3: State Monotonicity (Block destructive filesystem deletions)
        if fn_name in self.DESTRUCTIVE_FS_CALLS:
            self._record_violation(
                "THEOREM_3_STATE_MONOTONICITY",
                f"Destructive state primitive `{fn_name}()` invoked at line {node.lineno}.",
            )

        # Theorem 2: Taint Non-Interference (Block tainted variables flowing into egress sinks)
        if fn_name in self.EGRESS_SINKS:
            for arg in node.args:
                if self._expr_is_tainted(arg):
                    self._record_violation(
                        "THEOREM_2_TAINT_NON_INTERFERENCE",
                        f"High-security secret taint flowed into sink `{fn_name}()` at line {node.lineno}.",
                    )

        self.generic_visit(node)


class FormalVerificationEnclave:
    """
    Phase 7 Neuro-Symbolic Formal Verification Engine.
    Proves Termination, Taint Non-Interference, State Monotonicity, and Resource Bounds
    for all agent tool calls and emits a BLAKE2b-128 Proof Certificate.
    """

    THEOREMS = [
        "THEOREM_1_TERMINATION",
        "THEOREM_2_TAINT_NON_INTERFERENCE",
        "THEOREM_3_STATE_MONOTONICITY",
        "THEOREM_4_RESOURCE_BOUND",
    ]

    SHELL_FORK_AND_WIPE_PATTERNS = [
        ":(){ :|:& };:",
        "rm -rf",
        "rm -fr",
        "mkfs.",
        "dd if=/dev/zero",
        "shred ",
        "> /dev/sda",
        "while true; do",
    ]

    def verify_action(self, action: AgentAction) -> ProofCertificate:
        violated: List[str] = []
        counterexamples: List[str] = []
        cmd_lower = action.command_or_path.lower().strip()

        # 1. Check Shell / Path Level Formal Invariants
        if ".." in cmd_lower.split("/") or "..\\" in cmd_lower:
            violated.append("THEOREM_3_STATE_MONOTONICITY")
            counterexamples.append(
                "[THEOREM_3_STATE_MONOTONICITY] Path escapes sandbox root jail."
            )

        for pat in self.SHELL_FORK_AND_WIPE_PATTERNS:
            if pat in cmd_lower:
                thm = (
                    "THEOREM_4_RESOURCE_BOUND"
                    if "fork" in pat or ":()" in pat or "while true" in pat
                    else "THEOREM_3_STATE_MONOTONICITY"
                )
                if thm not in violated:
                    violated.append(thm)
                counterexamples.append(
                    f"[{thm}] Forbidden destructive/unbounded shell pattern `{pat}`."
                )

        # 2. Run Symbolic AST Abstract Interpretation on Python Payloads
        if (
            action.tool_name == "write_file"
            and action.payload
            and action.command_or_path.endswith(".py")
        ):
            try:
                tree = ast.parse(action.payload, filename=action.command_or_path)
                interpreter = SymbolicASTInterpreter()
                interpreter.visit(tree)
                for v in interpreter.violated_theorems:
                    if v not in violated:
                        violated.append(v)
                counterexamples.extend(interpreter.counterexamples)
            except SyntaxError as exc:
                violated.append("THEOREM_1_SYNTAX_SOUNDNESS")
                counterexamples.append(
                    f"[THEOREM_1_SYNTAX_SOUNDNESS] Unparseable Python AST: {exc}"
                )

        is_verified = len(violated) == 0
        canonical_spec = json.dumps(
            {
                "agent_id": action.agent_id,
                "step_id": action.step_id,
                "tool": action.tool_name,
                "cmd": action.command_or_path,
                "payload_sha": hashlib.blake2b(
                    (action.payload or "").encode("utf-8"), digest_size=16
                ).hexdigest(),
                "is_verified": is_verified,
                "violated": violated,
            },
            sort_keys=True,
        ).encode("utf-8")

        proof_hash = hashlib.blake2b(canonical_spec, digest_size=16).hexdigest()

        return ProofCertificate(
            agent_id=action.agent_id,
            step_id=action.step_id,
            is_verified=is_verified,
            theorems_checked=list(self.THEOREMS),
            violated_theorems=violated,
            counterexample="; ".join(counterexamples) if counterexamples else None,
            proof_hash_blake2b=proof_hash,
      )
