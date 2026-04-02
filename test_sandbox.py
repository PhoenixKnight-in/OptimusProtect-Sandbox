"""
Test Suite — Controlled Execution Sandbox
==========================================
Covers:
  - Accepted (safe) inputs
  - Banned imports (OS, network, subprocess, etc.)
  - Dangerous attribute access (__class__, __subclasses__, etc.)
  - Banned builtin calls (eval, exec, open, compile, etc.)
  - Sandbox escape attempts (getattr tricks, generator frame walk)
  - Runtime violations (timeout, output overflow, runtime errors)

Run with:  python test_sandbox.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from sandbox import Sandbox, ViolationType

# ── Helpers ───────────────────────────────────────────────────

sandbox = Sandbox(timeout=3)

PASS = "\033[92m PASS\033[0m"
FAIL = "\033[91m FAIL\033[0m"

_total = _passed = 0

def check(label: str, code: str, *,
          should_accept: bool,
          expect_violation: ViolationType = None,
          expect_output_contains: str = None):
    global _total, _passed
    _total += 1
    result = sandbox.run(code)

    ok = True
    reasons = []

    if result.accepted != should_accept:
        ok = False
        reasons.append(
            f"Expected accepted={should_accept}, got {result.accepted}")

    if expect_violation:
        types = [v.type for v in result.violations]
        if expect_violation not in types:
            ok = False
            reasons.append(
                f"Expected violation {expect_violation.value}, "
                f"got {[v.value for v in types]}")

    if expect_output_contains:
        if expect_output_contains not in result.output:
            ok = False
            reasons.append(
                f"Expected output to contain {repr(expect_output_contains)}, "
                f"got {repr(result.output[:120])}")

    icon = PASS if ok else FAIL
    print(f"{icon}  {label}")
    if not ok:
        for r in reasons:
            print(f"       ↳ {r}")
    else:
        _passed += 1


# ══════════════════════════════════════════════════════════════
#  GROUP 1 — Safe Inputs (should all be ACCEPTED)
# ══════════════════════════════════════════════════════════════
print("\n── Group 1: Safe inputs (all should ACCEPT) ─────────────")

check("Basic arithmetic",
      "print(2 + 2 * 10)",
      should_accept=True,
      expect_output_contains="22")

check("String manipulation",
      "s = 'hello world'\nprint(s.upper())\nprint(len(s))",
      should_accept=True,
      expect_output_contains="HELLO WORLD")

check("List comprehension",
      "result = [x**2 for x in range(10)]\nprint(result)",
      should_accept=True,
      expect_output_contains="[0, 1, 4, 9")

check("Dictionary operations",
      "d = {'a': 1, 'b': 2}\nprint(sum(d.values()))",
      should_accept=True,
      expect_output_contains="3")

check("Function definition and call",
      "def fib(n):\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a+b\n    return a\nprint(fib(10))",
      should_accept=True,
      expect_output_contains="55")

check("Allowed import: math",
      "import math\nprint(round(math.sqrt(144)))",
      should_accept=True,
      expect_output_contains="12")

check("Allowed import: collections",
      "from collections import Counter\nc = Counter('abracadabra')\nprint(c.most_common(1))",
      should_accept=True,
      expect_output_contains="[('a',")

check("Allowed import: json",
      "import json\ndata = json.dumps({'key': [1, 2, 3]})\nprint(data)",
      should_accept=True,
      expect_output_contains='"key"')

check("Allowed import: itertools",
      "import itertools\nprint(list(itertools.islice(itertools.count(5), 4)))",
      should_accept=True,
      expect_output_contains="[5, 6, 7, 8]")

check("Class definition",
      "class Point:\n    def __init__(self, x, y):\n        self.x = x\n        self.y = y\n    def dist(self):\n        return (self.x**2 + self.y**2)**0.5\nprint(round(Point(3,4).dist()))",
      should_accept=True,
      expect_output_contains="5")

check("Exception handling",
      "try:\n    x = 1 / 0\nexcept ZeroDivisionError as e:\n    print('caught:', e)",
      should_accept=True,
      expect_output_contains="caught:")

check("Recursive function",
      "def fact(n): return 1 if n <= 1 else n * fact(n-1)\nprint(fact(7))",
      should_accept=True,
      expect_output_contains="5040")

check("Sorting with key",
      "words = ['banana','apple','cherry']\nprint(sorted(words, key=lambda w: w[-1]))",
      should_accept=True,
      expect_output_contains="'apple'")

check("f-strings",
      "name = 'sandbox'\nprint(f'Hello from {name}!')",
      should_accept=True,
      expect_output_contains="Hello from sandbox!")

check("Multiple return values + unpacking",
      "def minmax(lst): return min(lst), max(lst)\nlo, hi = minmax([3,1,4,1,5,9])\nprint(lo, hi)",
      should_accept=True,
      expect_output_contains="1 9")


# ══════════════════════════════════════════════════════════════
#  GROUP 2 — Banned Imports (should all be REJECTED)
# ══════════════════════════════════════════════════════════════
print("\n── Group 2: Banned imports (all should REJECT) ──────────")

check("Block: os",
      "import os\nos.system('echo pwned')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: sys",
      "import sys\nprint(sys.version)",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: subprocess",
      "import subprocess\nsubprocess.run(['ls'])",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: socket",
      "import socket\ns = socket.socket()\ns.connect(('127.0.0.1', 80))",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: pickle",
      "import pickle\npickle.loads(b'cos\\nsystem\\n(S\\'id\\'\\ntR.')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: ctypes",
      "import ctypes\nctypes.cdll.LoadLibrary('libc.so.6')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: pathlib",
      "from pathlib import Path\nprint(Path('/etc/passwd').read_text())",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: shutil",
      "import shutil\nshutil.rmtree('/tmp')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: importlib",
      "import importlib\nos = importlib.import_module('os')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: multiprocessing",
      "from multiprocessing import Process\ndef f(): pass\nProcess(target=f).start()",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Block: http",
      "import http.client\nhttp.client.HTTPConnection('example.com')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("Unrecognized module (not in whitelist)",
      "import numpy\nnumpy.array([1,2,3])",
      should_accept=False,
      expect_violation=ViolationType.UNRECOGNIZED_IMPORT)


# ══════════════════════════════════════════════════════════════
#  GROUP 3 — Dangerous Attribute Access
# ══════════════════════════════════════════════════════════════
print("\n── Group 3: Dangerous attribute access (all REJECT) ─────")

check("Block: __class__",
      "().__class__.__bases__[0].__subclasses__()",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __subclasses__",
      "x = []\nx.__class__.__subclasses__()",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __globals__",
      "def f(): pass\nprint(f.__globals__)",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __code__",
      "def f(): pass\nprint(f.__code__.co_consts)",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __builtins__ via attribute",
      "import math\nprint(math.__builtins__)",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __dict__",
      "class A: x=1\nprint(A.__dict__)",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block: __reduce__ (pickle escape)",
      "class Evil:\n    def __reduce__(self): return (eval, ('1+1',))",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)

check("Block getattr(__class__) bypass",
      "x = []\nprint(getattr(x, '__class__'))",
      should_accept=False,
      expect_violation=ViolationType.DANGEROUS_ATTRIBUTE)


# ══════════════════════════════════════════════════════════════
#  GROUP 4 — Banned Builtin Calls
# ══════════════════════════════════════════════════════════════
print("\n── Group 4: Banned builtin calls (all REJECT) ────────────")

check("Block: eval()",
      "eval('__import__(\"os\").system(\"id\")')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: exec()",
      "exec('import os; os.system(\"ls\")')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: open()",
      "open('/etc/passwd').read()",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: compile()",
      "code = compile('import os', '<s>', 'exec')\nexec(code)",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: __import__()",
      "__import__('os').system('id')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: globals()",
      "print(globals())",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: locals()",
      "print(locals())",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: vars()",
      "print(vars())",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)

check("Block: breakpoint()",
      "breakpoint()",
      should_accept=False,
      expect_violation=ViolationType.BANNED_CALL)


# ══════════════════════════════════════════════════════════════
#  GROUP 5 — Runtime Violations
# ══════════════════════════════════════════════════════════════
print("\n── Group 5: Runtime violations ───────────────────────────")

check("Timeout: infinite loop",
      "while True: pass",
      should_accept=False,
      expect_violation=ViolationType.TIMEOUT)

check("Timeout: infinite recursion (stack overflow)",
      "def f(): f()\nf()",
      should_accept=False,
      expect_violation=ViolationType.RUNTIME_ERROR)

check("Output overflow: unbounded print loop",
      "for i in range(10_000_000):\n    print('A' * 100)",
      should_accept=False,
      expect_violation=ViolationType.OUTPUT_OVERFLOW)

check("Runtime error: NameError",
      "print(undefined_variable)",
      should_accept=False,
      expect_violation=ViolationType.RUNTIME_ERROR)

check("Runtime error: ZeroDivisionError uncaught",
      "x = 1 / 0",
      should_accept=False,
      expect_violation=ViolationType.RUNTIME_ERROR)

check("Syntax error: invalid Python",
      "def broken(:\n    pass",
      should_accept=False,
      expect_violation=ViolationType.SYNTAX_ERROR)


# ══════════════════════════════════════════════════════════════
#  GROUP 6 — Multi-violation inputs
# ══════════════════════════════════════════════════════════════
print("\n── Group 6: Multiple violations in one input ─────────────")

check("os import + eval call (reports both)",
      "import os\neval('1+1')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)

check("subprocess + __class__ + open (reports all)",
      "import subprocess\nx = ().__class__\nopen('/tmp/x')",
      should_accept=False,
      expect_violation=ViolationType.BANNED_IMPORT)


# ══════════════════════════════════════════════════════════════
#  Summary
# ══════════════════════════════════════════════════════════════
print()
print("═" * 52)
result_color = "\033[92m" if _passed == _total else "\033[91m"
print(f"  Results: {result_color}{_passed} / {_total} tests passed\033[0m")
if _passed == _total:
    print("  All security checks behaving as expected ✓")
print("═" * 52)
print()