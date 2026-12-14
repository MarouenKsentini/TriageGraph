"""One command that proves the machine is ready.

    uv run --env-file .env python scripts\\doctor.py

Every line starts with OK, or with FAIL and the layer that is lying.
Exit code 0 = ready, 1 = something above must be fixed, in order.
"""

import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

REQUIRED = [
    "fastapi",
    "uvicorn",
    "pydantic",
    "httpx",
    "langgraph",
    "langchain_core",
    "faiss",
    "fastmcp",
    "pytest",
]


def line(ok: bool, msg: str) -> bool:
    print(("OK   " if ok else "FAIL ") + msg)
    return bool(ok)


def main() -> int:
    ok = True

    ok = line(sys.version_info[:2] == (3, 11), f"python {sys.version.split()[0]} (want 3.11)")

    in_venv = Path(sys.executable).parts[-3:-1] == (".venv", "Scripts")
    ok = line(in_venv, f"running from .venv ({sys.executable})")

    for mod in REQUIRED:
        try:
            importlib.import_module(mod)
            ok = line(True, f"import {mod}")
        except Exception as exc:  # noqa: BLE001 - report, never raise
            ok = line(False, f"import {mod}: {exc}")

    ok = line(shutil.which("nuclei") is not None, "nuclei on PATH")
    ok = line(shutil.which("docker") is not None, "docker CLI")

    try:
        res = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )
        ok = line(res.returncode == 0, "docker daemon " + (res.stdout or res.stderr).strip())
    except Exception:  # noqa: BLE001
        ok = line(False, "docker daemon")

    ok = line(Path(".env").exists(), ".env present")
    ok = line(bool(os.getenv("GOOGLE_API_KEY")), "GOOGLE_API_KEY visible to the process")
    ok = line(bool(os.getenv("LLM_MODEL")), f"LLM_MODEL = {os.getenv('LLM_MODEL')}")

    print("\nRESULT:", "ready" if ok else "not ready")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
