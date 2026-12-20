import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT_PATH = Path(__file__).with_name("select-qa-contracts.py")
SPEC = importlib.util.spec_from_file_location("qa_selector", SCRIPT_PATH)
assert SPEC and SPEC.loader
SELECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SELECTOR)
MANIFEST = SELECTOR._load_manifest(Path(__file__).with_name("qa-contracts.json"))


class QAContractSelectorTests(unittest.TestCase):
    def test_full_mode_selects_every_contract(self):
        selected, _ = SELECTOR.select(MANIFEST, [], True)
        self.assertEqual(selected, sorted(MANIFEST["contracts"]))

    def test_workflow_change_selects_every_contract(self):
        selected, _ = SELECTOR.select(
            MANIFEST, [".github/workflows/release.yml"], False
        )
        self.assertEqual(selected, sorted(MANIFEST["contracts"]))

    def test_transport_change_selects_all_runtime_contracts(self):
        selected, _ = SELECTOR.select(
            MANIFEST, ["internal/agentcore/run.go"], False
        )
        self.assertEqual(selected, sorted(MANIFEST["contracts"]))

    def test_platform_change_selects_cross_platform_and_container(self):
        selected, _ = SELECTOR.select(
            MANIFEST, ["internal/agentplatform/windows/collect.go"], False
        )
        self.assertIn("agent-cross-platform", selected)
        self.assertIn("agent-installed-container", selected)

    def test_dockerfile_selects_only_installed_container(self):
        selected, _ = SELECTOR.select(MANIFEST, ["Dockerfile"], False)
        self.assertEqual(selected, ["agent-installed-container"])

    def test_low_risk_documentation_change_selects_nothing(self):
        selected, _ = SELECTOR.select(MANIFEST, ["docs/operator-guide.md"], False)
        self.assertEqual(selected, [])

    def test_rust_only_change_skips_go_checks(self):
        # Fault guarded: Rust-only PRs running the full Go test/gosec suite
        # unnecessarily, or Go/workflow changes accidentally skipping Go checks.
        self.assertFalse(
            SELECTOR.go_checks_required(["rust/crates/core/src/agent.rs", "CHANGELOG.md"], False)
        )
        self.assertTrue(
            SELECTOR.go_checks_required(
                ["rust/crates/core/src/agent.rs", "internal/agentcore/run.go"], False
            )
        )
        self.assertTrue(
            SELECTOR.go_checks_required(
                ["rust/crates/core/src/agent.rs", ".github/workflows/ci.yml"], False
            )
        )
        self.assertTrue(
            SELECTOR.go_checks_required(["rust/crates/core/src/agent.rs"], True)
        )

    def test_unmapped_high_risk_path_fails_closed(self):
        manifest = {
            "schema_version": 1,
            "contracts": {"proof": {"reason": "proof"}},
            "high_risk_patterns": ["secure/**"],
            "rules": [
                {
                    "id": "known",
                    "reason": "known",
                    "patterns": ["secure/known/**"],
                    "contracts": ["proof"],
                }
            ],
        }
        with self.assertRaisesRegex(ValueError, "no QA rule"):
            SELECTOR.select(manifest, ["secure/new-risk/file.go"], False)

    def test_unknown_contract_is_rejected(self):
        manifest = {
            "schema_version": 1,
            "contracts": {"proof": {"reason": "proof"}},
            "high_risk_patterns": ["secure/**"],
            "rules": [
                {
                    "id": "broken",
                    "reason": "broken",
                    "patterns": ["secure/**"],
                    "contracts": ["missing"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown contracts"):
                SELECTOR._load_manifest(path)


if __name__ == "__main__":
    unittest.main()
