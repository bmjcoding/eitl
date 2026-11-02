"""The core library is standard library only: nothing outside eitl.durable
imports Temporal, nothing outside eitl.web imports the web stack (or anything
else outside the standard library), and the core imports neither package."""

import ast
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
CORE = sorted(p for p in (SRC / "eitl").glob("*.py"))


def test_no_core_module_imports_anything_outside_the_standard_library():
    for path in CORE:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module if node.level == 0 else f"eitl.{node.module or ''}"]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                assert top in sys.stdlib_module_names or top == "eitl", f"{path.name} imports {name}"
                assert not name.startswith(("eitl.durable", "eitl.web")), f"{path.name} imports {name}"


def test_the_core_imports_with_temporal_and_the_web_stack_unavailable():
    modules = ", ".join(f"eitl.{p.stem}" for p in CORE if p.stem != "__init__")
    blocked = "; ".join(f"sys.modules[{m!r}] = None" for m in ("temporalio", "cryptography", "uvicorn"))
    code = f"import sys; sys.path.insert(0, {str(SRC)!r}); {blocked}; import {modules}; print('ok')"
    # -B: isolated mode ignores PYTHONDONTWRITEBYTECODE, and a stale cache can hide a change.
    done = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "ok", done.stderr
