"""The core library is standard library only: nothing outside eitl.durable
imports Temporal (or anything else outside the standard library)."""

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
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                assert top in sys.stdlib_module_names or top == "eitl", f"{path.name} imports {name}"
                assert not name.startswith("eitl.durable"), f"{path.name} imports {name}"


def test_the_core_imports_with_temporal_unavailable():
    modules = ", ".join(f"eitl.{p.stem}" for p in CORE if p.stem != "__init__")
    code = (f"import sys; sys.path.insert(0, {str(SRC)!r}); sys.modules['temporalio'] = None; "
            f"import {modules}; print('ok')")
    # -B: isolated mode ignores PYTHONDONTWRITEBYTECODE, and a stale cache can hide a change.
    done = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "ok", done.stderr
