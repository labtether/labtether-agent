"""Prevent missing matrix checks or failed jobs from permitting a merge."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("ci_result", Path(__file__).with_name("check-ci-result.py"))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def results(selected=True, *, rust_selected=False, manual_or_tag=True):
    all_jobs = GATE.REQUIRED | set(GATE.CONDITIONAL) | set(GATE.RUST_CONDITIONAL)
    jobs = {name: {"result": "success"} for name in all_jobs}
    choice = "true" if selected else "false"
    rust_choice = "true" if rust_selected else "false"
    jobs["qa-select"]["outputs"] = {
        "checks_required": choice,
        "agent_cross_platform": choice,
        "agent_installed_container": choice,
        "rust_agent": rust_choice,
        "rust_agent_macos": rust_choice,
    }
    if not selected:
        for name in GATE.CONDITIONAL:
            jobs[name]["result"] = "skipped"
    elif not manual_or_tag:
        for name in GATE.MANUAL_OR_TAG_ONLY:
            jobs[name]["result"] = "skipped"
    if not rust_selected:
        for name in GATE.RUST_CONDITIONAL:
            jobs[name]["result"] = "skipped"
    return jobs


class CIResultTests(unittest.TestCase):
    def test_successful_selected_checks_and_documentation_skips_pass(self):
        GATE.validate(results(manual_or_tag=True), manual_or_tag=True)
        GATE.validate(results(selected=False), manual_or_tag=False)
        GATE.validate(results(selected=True, manual_or_tag=False), manual_or_tag=False)
        GATE.validate(results(selected=False, rust_selected=True), manual_or_tag=False)

    def test_each_failure_or_cancellation_blocks_even_when_not_selected(self):
        for manual_or_tag in (True, False):
            for selected in (True, False):
                for name in results():
                    for outcome in ("failure", "cancelled"):
                        with self.subTest(
                            manual_or_tag=manual_or_tag,
                            selected=selected,
                            job=name,
                            outcome=outcome,
                        ):
                            jobs = results(selected, manual_or_tag=manual_or_tag)
                            jobs[name]["result"] = outcome
                            with self.assertRaises(ValueError):
                                GATE.validate(jobs, manual_or_tag=manual_or_tag)

    def test_required_job_skips_block_on_manual_or_tag_runs(self):
        for name in results(rust_selected=True):
            with self.subTest(job=name):
                jobs = results(rust_selected=True, manual_or_tag=True)
                jobs[name]["result"] = "skipped"
                with self.assertRaises(ValueError):
                    GATE.validate(jobs, manual_or_tag=True)

    def test_pr_skips_allowed_only_for_manual_or_tag_only_jobs(self):
        # Fault guarded: PRs must pass when heavy Windows/container jobs skip,
        # while fast Linux cross-build jobs and Rust jobs still block if skipped.
        GATE.validate(results(selected=True, manual_or_tag=False), manual_or_tag=False)
        for name in ("cross-build", "cross-build-windows-amd64", "rust-agent", "rust-agent-macos"):
            with self.subTest(job=name):
                jobs = results(selected=True, rust_selected=True, manual_or_tag=False)
                jobs[name]["result"] = "skipped"
                with self.assertRaises(ValueError):
                    GATE.validate(jobs, manual_or_tag=False)

    def test_only_unselected_contracts_may_skip(self):
        for name, selection in GATE.CONDITIONAL.items():
            jobs = results(manual_or_tag=True)
            jobs["qa-select"]["outputs"][selection] = "false"
            jobs[name]["result"] = "skipped"
            GATE.validate(jobs, manual_or_tag=True)

    def test_unselected_rust_job_must_be_skipped(self):
        for name in GATE.RUST_CONDITIONAL:
            with self.subTest(job=name):
                jobs = results(selected=False, rust_selected=False)
                jobs[name]["result"] = "success"
                with self.assertRaises(ValueError):
                    GATE.validate(jobs, manual_or_tag=False)

    def test_missing_or_invalid_plan_cannot_authorize_skips(self):
        for name in results()["qa-select"]["outputs"]:
            for value in (None, "", "TRUE", True):
                with self.subTest(output=name, value=value):
                    jobs = results(False)
                    jobs["qa-select"]["outputs"][name] = value
                    with self.assertRaises(ValueError):
                        GATE.validate(jobs, manual_or_tag=False)
        jobs = results(False)
        jobs["qa-select"]["outputs"]["agent_cross_platform"] = "true"
        with self.assertRaises(ValueError):
            GATE.validate(jobs, manual_or_tag=False)

    def test_missing_job_cannot_disappear_from_the_gate(self):
        for name in results():
            with self.subTest(job=name):
                jobs = results(False)
                del jobs[name]
                with self.assertRaises(ValueError):
                    GATE.validate(jobs, manual_or_tag=False)

    def test_main_requires_valid_manual_or_tag_env(self):
        payload = json.dumps(results(selected=True, manual_or_tag=False))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.dict(os.environ, {"NEEDS_JSON": payload, "MANUAL_OR_TAG": "false"}, clear=True):
                self.assertEqual(GATE.main(), 0)
            with mock.patch.dict(os.environ, {"NEEDS_JSON": payload, "MANUAL_OR_TAG": "true"}, clear=True):
                self.assertEqual(GATE.main(), 1)
            for bad in (None, "", "TRUE"):
                env = {"NEEDS_JSON": payload}
                if bad is not None:
                    env["MANUAL_OR_TAG"] = bad
                with self.subTest(manual_or_tag=bad), mock.patch.dict(os.environ, env, clear=True):
                    self.assertEqual(GATE.main(), 1)

    def test_split_cross_build_jobs_are_both_gated(self):
        self.assertEqual(GATE.CONDITIONAL.get("cross-build"), "agent_cross_platform")
        self.assertEqual(GATE.CONDITIONAL.get("cross-build-windows-amd64"), "agent_cross_platform")
        self.assertEqual(GATE.CONDITIONAL.get("windows-tests"), "agent_cross_platform")
        self.assertEqual(GATE.MANUAL_OR_TAG_ONLY, {"windows-tests", "installed-container"})
        for failing in ("cross-build", "cross-build-windows-amd64"):
            with self.subTest(failing=failing):
                jobs = results(True, manual_or_tag=False)
                jobs[failing]["result"] = "failure"
                with self.assertRaises(ValueError):
                    GATE.validate(jobs, manual_or_tag=False)


if __name__ == "__main__":
    unittest.main()
