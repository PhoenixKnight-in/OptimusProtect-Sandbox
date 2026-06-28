# OptimusProtect-Sandbox

A controlled execution environment for running **untrusted Python code** safely. Three independent security layers work together so that no single bypass is enough to escape the sandbox — static analysis catches dangerous code before it runs, a restricted runtime limits what's available during execution, and thread-level guards cap how long and how much output a run can produce.

```
sandbox> print(2 + 2 * 10)
──────────────────────────────────────────────────
  ✓  ACCEPTED  (0.4 ms)
──────────────────────────────────────────────────
    22
──────────────────────────────────────────────────
```

```
sandbox> import os; os.system('echo pwned')
──────────────────────────────────────────────────
  ✗  REJECTED  (0.1 ms)
──────────────────────────────────────────────────
  1. [BannedImport]  ← line 1
       'os' is blocked (OS/file/network access)
──────────────────────────────────────────────────
```

## Why this exists

Running code that you didn't write — a user-submitted script, a plugin, an AI agent's generated output, a homework auto-grader submission — is one of the easiest ways to compromise a system if done naively. `eval()` and `exec()` alone are not a sandbox; Python's introspection model (`__class__`, `__globals__`, `__subclasses__`, pickle's `__reduce__` hook, etc.) gives untrusted code dozens of ways to walk back up to `os.system` even when obvious imports are blocked. OptimusProtect-Sandbox is built around that threat model specifically — every layer exists because of a concrete bypass technique, not as generic hardening.

## Architecture — Three Layers

### Layer 1: Static AST Analysis (pre-execution)

Before any code runs, it's parsed into an Abstract Syntax Tree and walked by `SecurityAnalyzer`, a `ast.NodeVisitor` subclass that inspects every node for unsafe patterns:

| Check | What it catches |
|---|---|
| `visit_Import` / `visit_ImportFrom` | Blocks `BANNED_MODULES` (os, sys, subprocess, socket, pickle, ctypes, importlib, …) and rejects anything not explicitly in `ALLOWED_MODULES` |
| `visit_Attribute` | Blocks access to `DANGEROUS_ATTRIBUTES` — dunder attributes like `__class__`, `__globals__`, `__subclasses__`, `__code__`, `__dict__` that expose Python internals |
| `visit_Call` | Blocks `BANNED_CALLS` (`eval`, `exec`, `open`, `compile`, `globals`, `locals`, `vars`, …), and separately detects the `getattr(x, '__class__')` pattern used to dodge direct attribute-access checks |
| `visit_FunctionDef` | Blocks user code from *defining* dangerous dunder methods — e.g. `__reduce__`, which can be used as a pickle-deserialization escape hatch |

If the analyzer finds anything, execution stops here. The code never reaches a runtime.

### Layer 2: Restricted Execution Environment

Code that passes static analysis runs inside a deliberately minimal `__builtins__` dict (`build_safe_builtins`), not the real one:

- Only names in `ALLOWED_BUILTINS` are exposed (`len`, `range`, `str`, `sorted`, common exception types, etc.) — everything else simply doesn't exist inside the sandbox namespace.
- `print` is swapped for a custom function that writes into a `BoundedBuffer` instead of real `stdout`.
- `__import__` is swapped for a wrapped version that re-checks every import against `ALLOWED_MODULES` at runtime — a deliberate second check, independent of the Layer 1 AST scan, so that if the AST layer is ever bypassed (e.g. via a dynamically constructed import the parser couldn't see coming), this catches it too.

### Layer 3: Thread-Level Resource Guards

The actual `exec()` call runs inside a **daemon thread**, not the main thread:

- The main thread calls `.join(timeout)`. If the code hasn't finished by then, it's still technically running, but the daemon thread is abandoned and dies silently when the process exits — there's no force-kill of a thread in Python, so containment relies on the daemon flag plus the calling process's own lifecycle.
- `BoundedBuffer` enforces a hard character cap on output and raises once exceeded, stopping runaway `print` loops from consuming unbounded memory.
- Both timeout and overflow are reported back as structured `Violation` objects, just like static-analysis failures.

## A note on the security model (whitelist vs. blacklist)

This project intentionally mixes both strategies, and it's worth being explicit about why, because they don't carry the same guarantees:

- **Module access is whitelisted** (`ALLOWED_MODULES`) — anything not explicitly permitted is rejected by default. This is the stronger pattern: new, unanticipated dangerous modules are blocked automatically, with no update required.
- **Attribute and call access is blacklisted** (`DANGEROUS_ATTRIBUTES`, `BANNED_CALLS`) — only attributes/calls that are *known to be dangerous* are blocked, and everything else is implicitly allowed. This is weaker in principle: a new Python-internals bypass technique not yet in either set would not be caught by Layer 1, though it would still have to survive Layer 2's restricted builtins and Layer 3's resource limits to do real damage.

The `getattr(x, '__class__')` check in `visit_Call` exists precisely because blacklisting attribute names is bypassable — direct `x.__class__` and indirect `getattr(x, '__class__')` are semantically identical but syntactically different AST nodes, so each evasion technique needs its own explicit check. This is the natural failure mode of denylists: completeness is never guaranteed, only as good as the known-attack list. Defense-in-depth (the runtime `__import__` check, the restricted builtins, the thread/output limits) is what keeps a single missed case from being a full escape.

## Threat Coverage (validated by `test_sandbox.py`)

| Category | Example attacks blocked | Violation type |
|---|---|---|
| OS/file/network access | `import os`, `subprocess`, `socket`, `pathlib`, `shutil`, `http` | `BannedImport` |
| Unlisted modules | `import numpy` (not explicitly allowed) | `UnrecognizedImport` |
| Internals walk / sandbox escape | `().__class__.__bases__[0].__subclasses__()`, `f.__globals__`, `f.__code__.co_consts` | `DangerousAttribute` |
| Indirect attribute access | `getattr(x, '__class__')` | `DangerousAttribute` |
| Pickle-based escape | `class Evil: def __reduce__(self): return (eval, ('1+1',))` | `DangerousAttribute` |
| Dynamic code execution | `eval(...)`, `exec(...)`, `compile(...)`, `__import__(...)` | `BannedCall` |
| Namespace introspection | `globals()`, `locals()`, `vars()` | `BannedCall` |
| Resource exhaustion | `while True: pass`, unbounded `print` loops | `Timeout`, `OutputOverflow` |
| Multi-violation inputs | combinations of the above in a single submission | all relevant violations reported together |

The test suite runs 40+ cases across six groups (safe inputs, banned imports, dangerous attributes, banned calls, runtime violations, and multi-violation inputs) and prints a pass/fail count.

## Usage

```bash
python sandbox.py
```

```
sandbox> print("hello")
sandbox> script
  ... def fib(n):
  ...     a, b = 0, 1
  ...     for _ in range(n):
  ...         a, b = b, a+b
  ...     return a
  ... print(fib(10))
  ...
sandbox> policy
sandbox> help
sandbox> exit
```

| Command | Description |
|---|---|
| `<any single-line code>` | Runs the line directly through all three layers |
| `script` | Enter multi-line code; blank line submits, Ctrl+C cancels |
| `policy` | Shows current timeout, output limit, and blocked-module count |
| `help` | Lists currently allowed modules |
| `exit` | Quit |

### Programmatic use

```python
from sandbox import Sandbox

sb = Sandbox(timeout=5)
result = sb.run("print(sum(range(100)))")

result.accepted          # bool
result.status            # "ACCEPTED" | "REJECTED" | "TERMINATED"
result.output            # captured stdout (from the bounded buffer)
result.violations        # list[Violation], empty if accepted
result.execution_ms       # wall-clock time for the run
```

## Running the tests

```bash
python test_sandbox.py
```

Outputs a pass/fail line per case, grouped by category, with a final `N / N tests passed` summary.

## Configuration

All limits and allow/deny lists are constants at the top of `sandbox.py`:

```python
MAX_EXECUTION_TIME = 5        # seconds
MAX_OUTPUT_CHARS   = 10_000   # characters

ALLOWED_MODULES = {"math", "json", "itertools", ...}
BANNED_MODULES  = {"os", "subprocess", "socket", ...}
ALLOWED_BUILTINS = {"len", "range", "str", ...}
DANGEROUS_ATTRIBUTES = {"__class__", "__globals__", ...}
BANNED_CALLS = {"eval", "exec", "open", ...}
```

## Known Limitations

Being upfront about what this sandbox does **not** protect against, since overstating a security tool's guarantees is worse than not building one:

- **Not a true OS-level sandbox.** There's no seccomp, no container, no separate process — this is a single-process, in-memory restriction. A novel CPython internals bypass not covered by `DANGEROUS_ATTRIBUTES` or `BANNED_CALLS` could still escape Layer 1; Layers 2 and 3 are the actual backstop in that case, not a guarantee.
- **Daemon threads aren't killed, they're abandoned.** A timed-out execution keeps running in the background until the process exits. CPU and memory used by an abandoned thread are not reclaimed mid-session.
- **No memory limit.** Only output character count and execution time are bounded; a script that allocates large in-memory structures without printing them isn't currently caught.
- **Denylist components age.** `DANGEROUS_ATTRIBUTES` and `BANNED_CALLS` reflect known Python sandbox-escape techniques at time of writing; new CPython versions or newly discovered techniques may require additions.

## Tech Stack

Python 3 standard library only — `ast`, `threading`, `io`, `time`, `dataclasses`, `enum`. No third-party dependencies.
