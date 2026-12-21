"""The core stays framework-free: importing every mcp_core module but the adapters loads no web
framework and not the MCP SDK (decisions 2026-12-21). Each adapter loads its own framework and
no other. Checked in a fresh interpreter, so a transitive import counts and nothing another test
imported hides one."""

import json
import subprocess
import sys

import pytest

FORBIDDEN = frozenset({"django", "starlette", "fastapi", "flask", "mcp"})
# Each optional extra's module, and the one framework it may load.
ADAPTERS = {"mcp_core.starlette": "starlette"}

# Imports the modules named in argv (all of mcp_core's but the adapters when none), then prints
# them and every top-level package then loaded.
PROBE = """
import importlib, json, pkgutil, sys
import mcp_core
every = [m.name for m in pkgutil.walk_packages(mcp_core.__path__, "mcp_core.")]
chosen = sys.argv[1:] or [name for name in every if name not in ADAPTERS]
for name in chosen:
    importlib.import_module(name)
loaded = sorted({n.split(".")[0] for n in sys.modules})
print(json.dumps({"every": every, "chosen": chosen, "loaded": loaded}))
"""


def probe(*modules: str) -> dict:
    code = f"ADAPTERS = {sorted(ADAPTERS)!r}\n{PROBE}"
    run = subprocess.run(
        [sys.executable, "-I", "-c", code, *modules], capture_output=True, text=True, check=True
    )
    return json.loads(run.stdout)


def test_mcp_core_imports_no_web_framework_and_not_the_sdk():
    found = probe()
    # The walk must have reached the modules, or an empty import proves nothing; and every
    # adapter named here must exist, or the exclusion hides nothing but a typo.
    assert "mcp_core.protocol" in found["chosen"]
    assert set(ADAPTERS) <= set(found["every"])
    assert FORBIDDEN.isdisjoint(found["loaded"]), sorted(FORBIDDEN & set(found["loaded"]))


@pytest.mark.parametrize(("module", "framework"), ADAPTERS.items())
def test_an_adapter_loads_its_framework_and_no_other(module, framework):
    loaded = set(probe(module)["loaded"])
    assert framework in loaded
    assert (FORBIDDEN - {framework}).isdisjoint(loaded), sorted(FORBIDDEN & loaded)
