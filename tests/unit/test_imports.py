"""The core stays framework-free: importing every mcp_core module loads no web framework and not
the MCP SDK (decisions 2026-12-21). Checked in a fresh interpreter, so a transitive import counts
and nothing another test imported hides one."""

import json
import subprocess
import sys

FORBIDDEN = frozenset({"django", "starlette", "fastapi", "flask", "mcp"})

# Prints the mcp_core modules it imported and every top-level package then loaded.
PROBE = """
import importlib, json, pkgutil, sys
import mcp_core
ours = [m.name for m in pkgutil.walk_packages(mcp_core.__path__, "mcp_core.")]
for name in ours:
    importlib.import_module(name)
print(json.dumps({"ours": ours, "loaded": sorted({n.split(".")[0] for n in sys.modules})}))
"""


def test_mcp_core_imports_no_web_framework_and_not_the_sdk():
    probe = subprocess.run(
        [sys.executable, "-I", "-c", PROBE], capture_output=True, text=True, check=True
    )
    found = json.loads(probe.stdout)
    # The walk must have reached the modules, or an empty import proves nothing.
    assert "mcp_core.protocol" in found["ours"]
    assert FORBIDDEN.isdisjoint(found["loaded"]), sorted(FORBIDDEN & set(found["loaded"]))
