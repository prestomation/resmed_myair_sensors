"""Tests for repository shell helper scripts."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_script_harness(tmp_path: Path, script_name: str) -> Path:
    """Copy one shell script plus a fake setup script into a temporary repo.

    Args:
        tmp_path (Path): Temporary directory supplied by pytest.
        script_name (str): Name of the shell helper under `scripts`.

    Returns:
        Path: Temporary repository root containing the copied harness.
    """
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "scripts" / script_name, scripts / script_name)
    (scripts / "setup").write_text(
        """#!/usr/bin/env bash
set -euo pipefail
mkdir -p .venv/bin
printf '#!/usr/bin/env bash\\necho python \"$@\" >> setup.log\\n' > .venv/bin/python
printf '#!/usr/bin/env bash\\necho prek \"$@\" >> setup.log\\n' > .venv/bin/prek
printf '#!/usr/bin/env bash\\necho mypy \"$@\" >> setup.log\\n' > .venv/bin/mypy
chmod +x .venv/bin/python .venv/bin/prek .venv/bin/mypy
echo setup >> setup.log
""",
        encoding="utf-8",
    )
    (scripts / "setup").chmod(0o755)
    (scripts / script_name).chmod(0o755)
    return repo


@pytest.mark.parametrize(
    ("script", "arguments", "command"),
    [
        ("test", ["tests/test_example.py"], "python -m pytest tests/test_example.py"),
        ("lint", [], "prek run -a"),
        ("live_smoke_test", ["--help"], "python scripts/live_smoke_test.py --help"),
    ],
)
def test_script_runs_setup_when_its_tools_are_missing(
    tmp_path: Path, script: str, arguments: list[str], command: str
) -> None:
    """Bootstrap the virtual environment before running a wrapped tool.

    Args:
        tmp_path (Path): Temporary directory used as the isolated repository harness.
        script (str): Wrapper script under test.
        arguments (list[str]): Arguments passed to the wrapper.
        command (str): Tool command expected after setup.
    """
    repo = _copy_script_harness(tmp_path, script)

    subprocess.run([str(repo / "scripts" / script), *arguments], check=True)

    assert (repo / "setup.log").read_text(encoding="utf-8").splitlines() == ["setup", command]
