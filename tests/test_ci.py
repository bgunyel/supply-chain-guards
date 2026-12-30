"""CI's own workflow: the shares of the mutation check, and the job that judges them.

The job named `tests` is the check a merge into main waits for. GitHub runs it,
so what is pinned here is what it is told: what it waits for, that it runs after
a failure too, and what its script makes of each result.
"""
from __future__ import annotations

import subprocess
import textwrap
from pathlib import Path

import pytest

import supply_chain_guards as package

#: Read from beside the package, where a mutant's copy of it stands.
CI = Path(package.__file__).parents[2] / ".github" / "workflows" / "ci.yml"

#: Every result GitHub gives a needed job.
RESULTS = ("success", "failure", "cancelled", "skipped")


def job(name: str, following: str) -> str:
    return CI.read_text().split(f"\n  {name}:\n")[1].split(f"\n  {following}:\n")[0]


def test_the_share_is_taken_from_the_matrix_and_not_written_again():
    """A total written beside the matrix would leave rows out when the matrix changed."""
    assert ("--share ${{ strategy.job-index }}/${{ strategy.job-total }}\n"
            in job("mutation", "tests"))


def test_the_final_job_waits_for_both_and_runs_whatever_they_did():
    """GitHub skips a job whose need failed, and a skipped check may not block a merge."""
    final = job("tests", "supply-chain")
    assert "    name: tests\n" in final
    assert "    needs: [suite, mutation]\n" in final
    assert "    if: always()\n" in final


@pytest.mark.parametrize("mutation", RESULTS)
@pytest.mark.parametrize("suite", RESULTS)
def test_the_final_job_passes_only_when_both_succeeded(suite, mutation):
    final = job("tests", "supply-chain")
    assert "          SUITE: ${{ needs.suite.result }}\n" in final
    assert "          MUTATION: ${{ needs.mutation.result }}\n" in final
    script = textwrap.dedent(final.split("\n        run: |\n")[1])
    done = subprocess.run(
        ["bash", "-e", "-c", script], capture_output=True, text=True,
        env={"SUITE": suite, "MUTATION": mutation})
    assert (done.returncode == 0) == (suite == mutation == "success"), done.stderr
