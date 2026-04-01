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
#  SECTION 1 — Security Policy Configuration
#  All security constraints are defined here as constants so
#  they can be audited and updated in a single place.
# ──────────────────────────────────────────────────────────────

# Everything NOT in this set is stripped from __builtins__.
ALLOWED_BUILTINS = {
    # Numeric / math
    "abs", "round", "min", "max", "sum", "pow", "divmod",
    "int", "float", "complex", "bool",
    # Strings / types
    "str", "repr", "len", "type", "isinstance", "issubclass",
    "chr", "ord", "hex", "oct", "bin", "format",
    # Collections
    "list", "tuple", "dict", "set", "frozenset",
    "range", "enumerate", "zip", "map", "filter",
    "sorted", "reversed",
    # Output (stdout only — we intercept sys.stdout ourselves)
    "print",
    # Safe introspection
    "dir", "hasattr",
    # Iteration helpers
    "iter", "next", "all", "any",
    # Exception base classes (needed for try/except in user code)
    "Exception", "ValueError", "TypeError", "KeyError",
    "IndexError", "StopIteration", "RuntimeError",
    "NotImplementedError", "AttributeError", "NameError",
    "ZeroDivisionError", "OverflowError", "AssertionError",
}

# Modules that are fully blocked (OS, network, subprocess, etc.)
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
    "tempfile", "io",  # file-like access
    "logging", "warnings",
}

# Modules that are explicitly allowed (safe math/data/string libs)
ALLOWED_MODULES = {
    "math", "cmath", "decimal", "fractions", "statistics",
    "random", "itertools", "functools", "operator",
    "string", "textwrap", "re",
    "datetime", "calendar", "time",
    "collections", "heapq", "bisect",
    "json",
    "pprint",
}

# Attribute names that bypass Python's security model.
# Accessing these lets attackers escape the sandbox.
DANGEROUS_ATTRIBUTES = {
    # Internal class hierarchy traversal
    "__class__", "__bases__", "__subclasses__", "__mro__",
    # Code object access (can reconstruct arbitrary bytecode)
    "__code__", "__closure__", "__globals__", "__func__",
    # Module / import internals
    "__import__", "__builtins__", "__module__", "__spec__",
    "__loader__", "__package__",
    # Pickle / serialization escape hatches
    "__reduce__", "__reduce_ex__", "__getstate__", "__setstate__",
    # Descriptor / MRO tricks
    "__init_subclass__", "__set_name__",
    # Frame / generator internals
    "gi_frame", "gi_code", "ag_frame",
    # Generic dict-of-everything
    "__dict__",
}

# Calls that are always blocked regardless of context
BANNED_CALLS = {
    "eval", "exec", "compile", "open", "input",
    "__import__", "breakpoint", "memoryview", "vars",
    "globals", "locals", "setattr", "delattr", "object",
    "staticmethod", "classmethod", "property", "super",
}

# Runtime limits
MAX_EXECUTION_TIME = 5        # seconds before thread is abandoned
MAX_OUTPUT_CHARS   = 10_000   # characters before output is cut off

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
    """A single security or runtime violation detected by the sandbox."""
    type:      ViolationType
    message:   str
    line:      Optional[int] = None
    col:       Optional[int] = None
    node_type: Optional[str] = None
 
    def __str__(self) -> str:
        loc = f" (line {self.line}, col {self.col})" if self.line else ""
        return f"[{self.type.value}]{loc}: {self.message}"
@dataclass
class ExecutionResult:
    """Full report returned after attempting to run user code."""
    accepted:        bool
    output:          str   = ""
    violations:      List[Violation] = field(default_factory=list)
    execution_ms:    float = 0.0
    terminated_early: bool = False
 
    @property
    def status(self) -> str:
        if self.terminated_early:
            return "TERMINATED"
        return "ACCEPTED" if self.accepted else "REJECTED"

