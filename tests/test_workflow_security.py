"""Workflow-level tests that protect low-privilege CI behavior."""

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@pytest.mark.parametrize(
    "workflow_name",
    ["linters.yml", "uv-lock-check.yml", "validate.yml", "pytest_check.yml"],
)
def test_validation_workflows_cannot_write_to_the_repository(workflow_name: str) -> None:
    """Grant only read access and never leave checkout credentials on disk.

    Args:
        workflow_name (str): Workflow that runs code from pull requests.
    """
    workflow = yaml.safe_load((WORKFLOWS / workflow_name).read_text(encoding="utf-8"))
    jobs = workflow["jobs"].values()

    assert workflow["permissions"] == {"contents": "read"}
    for job in jobs:
        assert set(job.get("permissions", {}).values()) <= {"read"}
    checkouts = [
        step
        for job in jobs
        for step in job["steps"]
        if step.get("uses", "").startswith("actions/checkout@")
    ]
    assert checkouts
    assert all(step["with"]["persist-credentials"] is False for step in checkouts)
