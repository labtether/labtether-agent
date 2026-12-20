#!/usr/bin/env python3
"""Keep one required check stable when a selected matrix is skipped."""

import json
import os
import sys


REQUIRED = {"line-limit", "qa-select", "go-checks"}
CONDITIONAL = {
    "cross-build": "agent_cross_platform",
    "cross-build-windows-amd64": "agent_cross_platform",
    "windows-tests": "agent_cross_platform",
    "installed-container": "agent_installed_container",
}
MANUAL_OR_TAG_ONLY = {"windows-tests", "installed-container"}
RUST_CONDITIONAL = {
    "rust-agent": "rust_agent",
    "rust-agent-macos": "rust_agent_macos",
}


def validate(jobs, manual_or_tag=True):
    expected = REQUIRED | set(CONDITIONAL) | set(RUST_CONDITIONAL)
    if not isinstance(jobs, dict) or set(jobs) != expected:
        raise ValueError("CI results do not contain the complete expected job set")
    if any(not isinstance(job, dict) for job in jobs.values()):
        raise ValueError("CI job results are invalid")
    for name in REQUIRED:
        if jobs[name].get("result") != "success":
            raise ValueError(f"Required CI job did not pass: {name}")
    outputs = jobs["qa-select"].get("outputs")
    names = ("checks_required", *CONDITIONAL.values(), *RUST_CONDITIONAL.values())
    if not isinstance(outputs, dict) or any(outputs.get(name) not in ("true", "false") for name in names):
        raise ValueError("QA selection did not produce a valid check plan")
    checks = outputs["checks_required"] == "true"
    for name, selection in CONDITIONAL.items():
        selected = outputs[selection] == "true"
        if selected and not checks:
            raise ValueError("QA selection requests a contract while disabling checks")
        must_run = selected and (manual_or_tag or name not in MANUAL_OR_TAG_ONLY)
        allowed = ("success",) if must_run else ("success", "skipped")
        if jobs[name].get("result") not in allowed:
            raise ValueError(f"Selected CI job failed or a skip was not allowed: {name}")
    for name, selection in RUST_CONDITIONAL.items():
        selected = outputs[selection] == "true"
        allowed = ("success",) if selected else ("skipped",)
        if jobs[name].get("result") not in allowed:
            raise ValueError(f"Rust CI job failed or skip mismatch: {name}")


def main():
    try:
        raw_trigger = os.environ["MANUAL_OR_TAG"]
        if raw_trigger not in ("true", "false"):
            raise ValueError("MANUAL_OR_TAG must be 'true' or 'false'")
        validate(json.loads(os.environ["NEEDS_JSON"]), manual_or_tag=raw_trigger == "true")
    except (KeyError, ValueError) as error:
        print(f"CI failed: {error}", file=sys.stderr)
        return 1
    print("All required CI checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
