"""
╔══════════════════════════════════════════════════════════════╗
║           Controlled Execution Sandbox  v1.0                 ║
║                                                              ║
║  Security Architecture (3 Layers):                          ║
║    1. Static AST Analysis  — pre-execution code inspection   ║
║    2. Restricted builtins  — whitelist-only exec environment ║
║    3. Runtime guards       — timeout + output size limits    ║
╚══════════════════════════════════════════════════════════════╝

KEY DESIGN: sys.stdout is NEVER redirected globally.
Instead, a custom print() is injected per-run into __builtins__.
This prevents timed-out threads from deadlocking the test suite
on Windows (the root cause of the Group 5 hang you observed).
"""

import ast
import sys
import io
import time
import threading
import textwrap
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum

# ──────────────────────────────────────────────────────────────
#  SECTION 1 — Security Policy
# ──────────────────────────────────────────────────────────────

ALLOWED_BUILTINS = {
    "abs", "round", "min", "max", "sum", "pow", "divmod",
    "int", "float", "complex", "bool",
    "str", "repr", "len", "type", "isinstance", "issubclass",
    "chr", "ord", "hex", "oct", "bin", "format",
    "list", "tuple", "dict", "set", "frozenset",
    "range", "enumerate", "zip", "map", "filter",
    "sorted", "reversed",
    "print",  # replaced below by _make_bounded_print()
    "dir", "hasattr",
    "iter", "next", "all", "any",
    "Exception", "ValueError", "TypeError", "KeyError",
    "IndexError", "StopIteration", "RuntimeError",
    "NotImplementedError", "AttributeError", "NameError",
    "ZeroDivisionError", "OverflowError", "AssertionError",
}

BANNED_MODULES = {
    "os", "sys", "subprocess", "shutil", "pathlib", "glob",
    "socket", "http", "urllib", "requests", "ftplib", "smtplib",
    "pickle", "shelve", "marshal", "copyreg",
    "ctypes", "cffi", "multiprocessing", "threading", "concurrent",
    "importlib", "pkgutil", "imp",
    "builtins", "__builtin__", "__future__",
    "signal", "pty", "tty", "termios", "fcntl", "select",
    "mmap", "resource", "gc", "weakref",
    "inspect", "dis", "code", "codeop", "traceback",
    "tempfile", "io", "logging", "warnings",
}

ALLOWED_MODULES = {
    "math", "cmath", "decimal", "fractions", "statistics",
    "random", "itertools", "functools", "operator",
    "string", "textwrap", "re",
    "datetime", "calendar", "time",
    "collections", "heapq", "bisect",
    "json", "pprint",
}

DANGEROUS_ATTRIBUTES = {
    "__class__", "__bases__", "__subclasses__", "__mro__",
    "__code__", "__closure__", "__globals__", "__func__",
    "__import__", "__builtins__", "__module__", "__spec__",
    "__loader__", "__package__",
    "__reduce__", "__reduce_ex__", "__getstate__", "__setstate__",
    "__init_subclass__", "__set_name__",
    "gi_frame", "gi_code", "ag_frame",
    "__dict__",
}

BANNED_CALLS = {
    "eval", "exec", "compile", "open", "input",
    "__import__", "breakpoint", "memoryview", "vars",
    "globals", "locals", "setattr", "delattr", "object",
    "staticmethod", "classmethod", "property", "super",
}

MAX_EXECUTION_TIME = 5
MAX_OUTPUT_CHARS   = 10_000


# ──────────────────────────────────────────────────────────────
#  SECTION 2 — Data Structures
# ──────────────────────────────────────────────────────────────

class ViolationType(Enum):
    SYNTAX_ERROR        = "SyntaxError"
    BANNED_IMPORT       = "BannedImport"
    UNRECOGNIZED_IMPORT = "UnrecognizedImport"
    DANGEROUS_ATTRIBUTE = "DangerousAttribute"
    BANNED_CALL         = "BannedCall"
    TIMEOUT             = "Timeout"
    OUTPUT_OVERFLOW     = "OutputOverflow"
    RUNTIME_ERROR       = "RuntimeError"


@dataclass
class Violation:
    type:      ViolationType
    message:   str
    line:      Optional[int] = None
    col:       Optional[int] = None
    node_type: Optional[str] = None

    def __str__(self):
        loc = f" (line {self.line})" if self.line else ""
        return f"[{self.type.value}]{loc}: {self.message}"


@dataclass
class ExecutionResult:
    accepted:         bool
    output:           str   = ""
    violations:       List[Violation] = field(default_factory=list)
    execution_ms:     float = 0.0
    terminated_early: bool  = False

    @property
    def status(self):
        if self.terminated_early:
            return "TERMINATED"
        return "ACCEPTED" if self.accepted else "REJECTED"


# ──────────────────────────────────────────────────────────────
#  SECTION 3 — Layer 1: AST Security Analyzer
# ──────────────────────────────────────────────────────────────

class SecurityAnalyzer(ast.NodeVisitor):
    def __init__(self):
        self.violations: List[Violation] = []

    def _flag(self, node, vtype, msg):
        self.violations.append(Violation(
            type=vtype, message=msg,
            line=getattr(node, "lineno", None),
            col=getattr(node, "col_offset", None),
            node_type=type(node).__name__,
        ))

    def visit_Import(self, node):
        for alias in node.names:
            top = alias.name.split(".")[0]
            if top in BANNED_MODULES:
                self._flag(node, ViolationType.BANNED_IMPORT,
                    f"'{alias.name}' is blocked (OS/file/network access)")
            elif top not in ALLOWED_MODULES:
                self._flag(node, ViolationType.UNRECOGNIZED_IMPORT,
                    f"'{alias.name}' is not in the allowed module whitelist")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        module = (node.module or "").split(".")[0]
        if module in BANNED_MODULES:
            self._flag(node, ViolationType.BANNED_IMPORT,
                f"'from {node.module} import ...' is blocked")
        elif module not in ALLOWED_MODULES:
            self._flag(node, ViolationType.UNRECOGNIZED_IMPORT,
                f"'from {node.module} import ...' is not in the whitelist")
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr in DANGEROUS_ATTRIBUTES:
            self._flag(node, ViolationType.DANGEROUS_ATTRIBUTE,
                f"'.{node.attr}' is restricted — exposes Python internals")
        self.generic_visit(node)

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in BANNED_CALLS:
            self._flag(node, ViolationType.BANNED_CALL,
                f"Call to '{node.func.id}()' is not permitted")
        # Catch getattr(x, '__class__') bypass
        if (isinstance(node.func, ast.Name) and node.func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
                and node.args[1].value in DANGEROUS_ATTRIBUTES):
            self._flag(node, ViolationType.DANGEROUS_ATTRIBUTE,
                f"getattr() bypassing restriction on '{node.args[1].value}'")
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        # Block dangerous dunder method definitions (e.g. __reduce__ for pickle escape)
        if node.name in DANGEROUS_ATTRIBUTES:
            self._flag(node, ViolationType.DANGEROUS_ATTRIBUTE,
                f"Defining '{node.name}' is restricted — "
                f"this hook can escape the sandbox via serialization")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef


# ──────────────────────────────────────────────────────────────
#  SECTION 4 — Layer 2: Restricted Builtins + Bounded Output
#
#  WHY inject print() instead of redirecting sys.stdout:
#    Redirecting sys.stdout is a GLOBAL side-effect. If a thread
#    is abandoned after a timeout (it cannot be hard-killed in
#    Python), it still holds a reference to the redirected stdout.
#    When the next test redirects stdout again there is a race
#    between the two threads — on Windows this causes a silent
#    deadlock and the whole test suite hangs after Group 4.
#
#    Injecting a per-run print() into __builtins__ means each run
#    has a completely private output channel. Abandoned threads
#    write into their own dead BoundedBuffer. They can never touch
#    anything the main thread owns.
# ──────────────────────────────────────────────────────────────

class BoundedBuffer:
    """Thread-safe output buffer with a hard character limit."""

    def __init__(self, max_chars: int = MAX_OUTPUT_CHARS):
        self._buf     = io.StringIO()
        self._max     = max_chars
        self._written = 0
        self._lock    = threading.Lock()
        self.overflow = False

    def write(self, text: str) -> None:
        with self._lock:
            if self.overflow:
                return
            self._written += len(text)
            if self._written > self._max:
                self.overflow = True
                raise RuntimeError(
                    f"Output limit of {self._max:,} characters exceeded.")
            self._buf.write(text)

    def getvalue(self) -> str:
        with self._lock:
            return self._buf.getvalue()


def _make_bounded_print(buf: BoundedBuffer):
    """Custom print() that writes to buf, not sys.stdout."""
    def _print(*args, sep=" ", end="\n", **_ignored):
        buf.write(sep.join(str(a) for a in args) + end)
    return _print


def _make_safe_importer():
    """Runtime backup: block imports not in ALLOWED_MODULES."""
    _real = __import__
    def _safe_import(name, *args, **kwargs):
        top = name.split(".")[0]
        if top not in ALLOWED_MODULES:
            raise ImportError(f"Sandbox: '{name}' is not permitted.")
        return _real(name, *args, **kwargs)
    return _safe_import


def build_safe_builtins(buf: BoundedBuffer) -> dict:
    import builtins as _b
    safe = {n: getattr(_b, n) for n in ALLOWED_BUILTINS if hasattr(_b, n)}
    safe["print"]           = _make_bounded_print(buf)   # custom per-run
    safe["__build_class__"] = _b.__build_class__          # needed for `class`
    safe["__import__"]      = _make_safe_importer()       # runtime whitelist
    return safe


# ──────────────────────────────────────────────────────────────
#  SECTION 5 — Layer 3: Sandbox Executor
# ──────────────────────────────────────────────────────────────

class Sandbox:
    def __init__(self, timeout: float = MAX_EXECUTION_TIME):
        self.timeout = timeout

    def run(self, code: str) -> ExecutionResult:
        result = ExecutionResult(accepted=False)

        # Phase 1 — Syntax
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            result.violations.append(Violation(
                type=ViolationType.SYNTAX_ERROR,
                message=str(e), line=e.lineno))
            return result

        # Phase 2 — Static AST scan
        analyzer = SecurityAnalyzer()
        analyzer.visit(tree)
        if analyzer.violations:
            result.violations = analyzer.violations
            return result

        # Phase 3 — Restricted exec in a daemon thread
        buf = BoundedBuffer(MAX_OUTPUT_CHARS)
        sandbox_globals = {
            "__builtins__": build_safe_builtins(buf),
            "__name__":     "__sandbox__",
            "__doc__":      None,
        }
        exc_holder: List[Optional[Exception]] = [None]

        def _execute():
            try:
                exec(compile(tree, "<sandbox>", "exec"), sandbox_globals)
            except Exception as exc:
                exc_holder[0] = exc
            # No sys.stdout redirect — safe to abandon on timeout

        thread = threading.Thread(target=_execute, daemon=True)
        t0 = time.perf_counter()
        thread.start()
        thread.join(self.timeout)
        result.execution_ms = (time.perf_counter() - t0) * 1000

        if thread.is_alive():
            # Abandoned — daemon thread dies with the process
            result.terminated_early = True
            result.violations.append(Violation(
                type=ViolationType.TIMEOUT,
                message=(f"Execution exceeded the {self.timeout}s limit. "
                         "Likely cause: infinite loop or heavy computation.")))
            return result

        if buf.overflow:
            result.violations.append(Violation(
                type=ViolationType.OUTPUT_OVERFLOW,
                message=f"Output exceeded {MAX_OUTPUT_CHARS:,} characters."))
            result.output = buf.getvalue()
            return result

        if exc_holder[0] is not None:
            exc = exc_holder[0]
            result.violations.append(Violation(
                type=ViolationType.RUNTIME_ERROR,
                message=f"{type(exc).__name__}: {exc}"))
            result.output = buf.getvalue()
            return result

        result.accepted = True
        result.output   = buf.getvalue()
        return result


# ──────────────────────────────────────────────────────────────
#  SECTION 6 — CLI
# ──────────────────────────────────────────────────────────────

RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
GRAY   = "\033[90m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

BANNER = f"""{CYAN}
  ╔══════════════════════════════════════════════════╗
  ║       Controlled Execution Sandbox  v1.0         ║
  ║  Safe Python evaluation with 3-layer security    ║
  ╠══════════════════════════════════════════════════╣
  ║  Commands:  run · script · policy · help · exit  ║
  ╚══════════════════════════════════════════════════╝
{RESET}"""


def render_result(result: ExecutionResult) -> None:
    sep = f"{GRAY}{'─'*50}{RESET}"
    print(sep)
    if result.accepted:
        print(f"  {GREEN}✓  ACCEPTED{RESET}  {GRAY}({result.execution_ms:.1f} ms){RESET}")
        print(sep)
        if result.output.strip():
            for line in result.output.rstrip().splitlines():
                print(f"    {line}")
        else:
            print(f"  {GRAY}(no output){RESET}")
    else:
        icon  = "⚡" if result.terminated_early else "✗"
        color = YELLOW if result.terminated_early else RED
        print(f"  {color}{icon}  {result.status}{RESET}  "
              f"{GRAY}({result.execution_ms:.1f} ms){RESET}")
        print(sep)
        for i, v in enumerate(result.violations, 1):
            loc = f"  {GRAY}← line {v.line}{RESET}" if v.line else ""
            print(f"  {i}. {YELLOW}[{v.type.value}]{RESET}{loc}")
            for w in textwrap.wrap(v.message, 54, subsequent_indent="       "):
                print(f"       {w}")
        if result.output.strip():
            print(sep)
            print(f"{GRAY}  Partial output:{RESET}")
            for line in result.output.rstrip().splitlines():
                print(f"    {line}")
    print(sep)


def run_cli() -> None:
    print(BANNER)
    sandbox = Sandbox()
    while True:
        try:
            cmd = input(f"{CYAN}sandbox>{RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{GRAY}Goodbye.{RESET}")
            break
        if not cmd:
            continue
        if cmd == "exit":
            print(f"{GRAY}Goodbye.{RESET}")
            break
        elif cmd == "help":
            print(f"\n  Allowed modules: {', '.join(sorted(ALLOWED_MODULES))}\n")
        elif cmd == "policy":
            print(f"\n  Timeout: {MAX_EXECUTION_TIME}s  |  "
                  f"Max output: {MAX_OUTPUT_CHARS:,} chars  |  "
                  f"Blocked modules: {len(BANNED_MODULES)}\n")
        elif cmd == "script":
            print(f"{GRAY}  Enter code. Blank line to run, Ctrl+C to cancel.{RESET}")
            lines = []
            try:
                while True:
                    line = input(f"  {GRAY}...{RESET} ")
                    if line == "":
                        break
                    lines.append(line)
            except KeyboardInterrupt:
                print(f"\n  {GRAY}Cancelled.{RESET}")
                continue
            if lines:
                render_result(sandbox.run("\n".join(lines)))
        else:
            render_result(sandbox.run(cmd))


if __name__ == "__main__":
    run_cli()