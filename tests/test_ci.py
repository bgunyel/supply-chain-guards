"""CI's own workflow: the shares of the mutation check, and the job that judges them.

The job named `tests` is the check a merge into main waits for. GitHub runs it,
so what is pinned here is what GitHub is told: what that job waits for, that it
runs after a failure too, what its script makes of each result, and that no
setting lets a failure count as a success or another job answer to its name.
"""
from __future__ import annotations

import re
import subprocess
import textwrap
from pathlib import Path

import pytest

import supply_chain_guards as package

#: Read from beside the package, where a mutant's copy of it stands.
CI = Path(package.__file__).parents[2] / ".github" / "workflows" / "ci.yml"

#: Every result GitHub gives a needed job.
RESULTS = ("success", "failure", "cancelled", "skipped")


#: The jobs that run the tests and judge them.
OURS = ("suite", "mutation", "tests")


def jobs_of(workflow: Path) -> dict[str, str]:
    """Each job of a workflow, by its key: the lines under it."""
    body = workflow.read_text().split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], ("\n" + text for text in parts[2::2])))


def check_name(key: str, text: str) -> str:
    """The name a job's check is reported under: its `name`, or else its key."""
    named = re.search(r"^    name: *(.+?) *$", text, re.MULTILINE)
    return named[1].strip("'\"") if named else key


def test_the_share_is_taken_from_the_matrix_and_not_written_again():
    """A total written beside the matrix would leave rows out when the matrix changed."""
    assert ("--share ${{ strategy.job-index }}/${{ strategy.job-total }}\n"
            in jobs_of(CI)["mutation"])


def test_the_final_job_waits_for_both_and_runs_whatever_they_did():
    """GitHub skips a job whose need failed, and a skipped check may not block a merge."""
    final = jobs_of(CI)["tests"]
    assert "    needs: [suite, mutation]\n" in final
    assert "    if: always()\n" in final


@pytest.mark.parametrize("mutation", RESULTS)
@pytest.mark.parametrize("suite", RESULTS)
def test_the_final_job_passes_only_when_both_succeeded(suite, mutation):
    final = jobs_of(CI)["tests"]
    assert "          SUITE: ${{ needs.suite.result }}\n" in final
    assert "          MUTATION: ${{ needs.mutation.result }}\n" in final
    script = textwrap.dedent(final.split("\n        run: |\n")[1])
    done = subprocess.run(
        ["bash", "-e", "-c", script], capture_output=True, text=True,
        env={"SUITE": suite, "MUTATION": mutation})
    assert (done.returncode == 0) == (suite == mutation == "success"), done.stderr


def test_the_final_job_alone_reports_as_tests():
    """The ruleset for main requires a check by this name, whichever job reports it."""
    named = [(path.name, key)
             for path in sorted(CI.parent.glob("*.y*ml"))
             for key, text in jobs_of(path).items()
             # A job that calls a workflow reports as "its name / the inner job's".
             if "\n    uses:" not in text and check_name(key, text) == "tests"]
    assert named == [("ci.yml", "tests")]


def test_no_job_or_step_can_fail_and_still_count_as_passed():
    assert "continue-on-error" not in CI.read_text()


def test_nothing_but_the_final_job_is_conditional():
    """A step that is skipped leaves its job a success."""
    conditions = [line for name in OURS
                  for line in re.findall(r"^ *(?:- )?if:.*$", jobs_of(CI)[name], re.MULTILINE)]
    assert conditions == ["    if: always()"]


def test_one_missed_mutant_does_not_cancel_the_other_shares():
    assert "      fail-fast: false\n" in jobs_of(CI)["mutation"]


@pytest.mark.parametrize("name", OURS)
def test_each_job_has_its_own_time_limit(name):
    """Without one, GitHub gives a job six hours."""
    assert re.search(r"^    timeout-minutes: \d+$", jobs_of(CI)[name], re.MULTILINE)
