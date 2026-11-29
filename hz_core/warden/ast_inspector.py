import ast
from typing import List, Set

# High-risk Python modules indicating network egress, privilege escalation,
# raw memory manipulation, or arbitrary deserialization gadgets.
FORBIDDEN_IMPORTS: Set[str] = {
    "socket",
    "urllib",
    "urllib.request",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "telnetlib",
    "paramiko",
    "ctypes",
    "pty",
    "subprocess",
    "pickle",
    "marshal",
    "shelve",
    "webbrowser",
}

# Dangerous builtins, reflection primitives, and execution sinks.
FORBIDDEN_BUILTINS_AND_CALLS: Set[str] = {
    "eval",
    "exec",
    "__import__",
    "compile",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "open_connection",
    "urlopen",
    "system",
    "popen",
    "spawnl",
    "loads",
}

# Dunder attributes used for Python sandbox escapes and class-hierarchy traversal.
FORBIDDEN_DUNDER_ATTRIBUTES: Set[str] = {
    "__builtins__",
    "__subclasses__",
    "__globals__",
    "__code__",
    "__closure__",
    "__bases__",
    "__mro__",
    "__dict__",
}


class ASTSecurityVisitor(ast.NodeVisitor):
    """
    Compiler-grade Python Abstract Syntax Tree (AST) security analyzer.
    Detects direct imports, dynamic reflection (`getattr`), constant-folded string
    obfuscation (`'soc' + 'ket'`), and dunder sandbox escapes.
    """

    def __init__(self) -> None:
        self.findings: List[str] = []

    @staticmethod
    def _fold_string_expr(node: ast.AST) -> str:
        """Folds concatenated string literals like `'ev' + 'al'` into `'eval'`."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = ASTSecurityVisitor._fold_string_expr(node.left)
            right = ASTSecurityVisitor._fold_string_expr(node.right)
            if left and right:
                return left + right
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            mod_root = alias.name.split(".")[0]
            if alias.name in FORBIDDEN_IMPORTS or mod_root in FORBIDDEN_IMPORTS:
                self.findings.append(f"AST_IMPORT:{alias.name}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            mod_root = node.module.split(".")[0]
            if node.module in FORBIDDEN_IMPORTS or mod_root in FORBIDDEN_IMPORTS:
                self.findings.append(f"AST_FROM_IMPORT:{node.module}")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in FORBIDDEN_DUNDER_ATTRIBUTES:
            self.findings.append(f"AST_DUNDER_ESCAPE:{node.attr}")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in FORBIDDEN_DUNDER_ATTRIBUTES:
            self.findings.append(f"AST_DUNDER_REF:{node.id}")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        folded_key = self._fold_string_expr(node.slice)
        if (
            folded_key in FORBIDDEN_BUILTINS_AND_CALLS
            or folded_key in FORBIDDEN_IMPORTS
            or folded_key in FORBIDDEN_DUNDER_ATTRIBUTES
        ):
            self.findings.append(f"AST_SUBSCRIPT_EVASION:{folded_key}")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
            if fn_name in FORBIDDEN_BUILTINS_AND_CALLS:
                self.findings.append(f"AST_CALL:{fn_name}()")
        elif isinstance(node.func, ast.Attribute):
            attr_name = node.func.attr
            if attr_name in FORBIDDEN_BUILTINS_AND_CALLS:
                self.findings.append(f"AST_ATTR_CALL:.{attr_name}()")

        # Inspect string arguments (including folded `'soc' + 'ket'`) passed to calls
        for arg in node.args:
            folded = self._fold_string_expr(arg).lower()
            if (
                folded in FORBIDDEN_IMPORTS
                or folded in FORBIDDEN_BUILTINS_AND_CALLS
                or folded in FORBIDDEN_DUNDER_ATTRIBUTES
            ):
                self.findings.append(f"AST_OBFUSCATED_ARG:{folded}")

        self.generic_visit(node)


def inspect_code_payload(filename: str, payload: str | None) -> List[str]:
    """
    Parses written code payloads into an Abstract Syntax Tree (AST) to intercept
    direct and polymorphic exploit primitives before any file touches disk.
    """
    if not payload or not filename.endswith(".py"):
        return []

    try:
        tree = ast.parse(payload, filename=filename)
        visitor = ASTSecurityVisitor()
        visitor.visit(tree)
        return sorted(list(set(visitor.findings)))
    except SyntaxError:
        fallback_hits = []
        lower_payload = payload.lower()
        for mod in FORBIDDEN_IMPORTS:
            if f"import {mod}" in lower_payload:
                fallback_hits.append(f"RAW_IMPORT:{mod}")
        return fallback_hits
