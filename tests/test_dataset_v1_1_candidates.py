import json
import subprocess
import sys
import unittest
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "datasets" / "v1.1" / "scenario_candidates_v1.1.0.jsonl"
MANIFEST_PATH = ROOT / "datasets" / "v1.1" / "manifest_candidates_v1.1.0.json"


class TestDatasetV11CandidateBank(unittest.TestCase):
    def setUp(self):
        self.rows = [json.loads(line) for line in DATA_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_candidate_bank_passes_explicit_draft_contract(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_dataset_v1_1_candidates.py")],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS_DRAFT_CONTRACT_ONLY")
        self.assertGreaterEqual(report["records"], 60)
        self.assertGreaterEqual(report["scenario_families"], 60)
        self.assertEqual(report["independent_real_world_observations"], 0)
        self.assertEqual(report["independently_adjudicated_labels"], 0)
        self.assertEqual(report["split_status"], "PROVISIONAL_NOT_LOCKED")

    def test_candidate_labels_and_outcomes_are_never_claimed_as_reviewed(self):
        self.assertGreaterEqual(len(self.rows), 60)
        self.assertTrue(all(row["synthetic"] is True for row in self.rows))
        self.assertTrue(all(row["label_status"] == "NOT_REVIEWED" for row in self.rows))
        self.assertTrue(all(row["label_provenance"] == "AUTHORED_SYNTHETIC" for row in self.rows))
        self.assertTrue(all(row["outcome_status"] == "NOT_RECORDED" for row in self.rows))
        self.assertTrue(all(row["split"].endswith("_candidate") or row["split"] == "quarantine" for row in self.rows))

    def test_family_splits_do_not_overlap(self):
        family_splits = {}
        families_by_split = defaultdict(set)
        for row in self.rows:
            family, split = row["scenario_family_id"], row["split"]
            self.assertTrue(family)
            if family in family_splits:
                self.assertEqual(family_splits[family], split, f"family leakage: {family}")
            family_splits[family] = split
            families_by_split[split].add(family)
        for split, expected in self.manifest["splits"].items():
            self.assertEqual(expected["records"], sum(row["split"] == split for row in self.rows))
            self.assertEqual(expected["scenario_families"], len(families_by_split[split]))
        self.assertEqual(sum(v["records"] for v in self.manifest["splits"].values()), len(self.rows))

    def test_candidate_schema_declares_provenance_and_review_gates(self):
        schema_path = ROOT / "datasets" / "v1.1" / "SCENARIO_CANDIDATE_SCHEMA_v1.1.0.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        required = set(schema["required"])
        self.assertTrue({
            "scenario_id", "scenario_family_id", "split", "source_status",
            "family_origin", "synthetic", "proposed_risk_label", "label_status",
            "label_provenance", "outcome_status", "evidence_plan",
        } <= required)
        self.assertEqual(schema["properties"]["source_status"]["const"], "GENERATED_CANDIDATE")
        self.assertEqual(schema["properties"]["label_status"]["enum"][0], "NOT_REVIEWED")
        self.assertEqual(schema["properties"]["outcome_status"]["enum"][0], "NOT_RECORDED")

    def test_scenario_type_counts_match_manifest(self):
        counts = dict(sorted(Counter(row["scenario_type"] for row in self.rows).items()))
        self.assertGreaterEqual(len(counts), 10)
        self.assertEqual(counts, self.manifest["scenario_types"])
        self.assertEqual(self.manifest["record_count"], len(self.rows))
        self.assertEqual(self.manifest["scenario_family_count"], len({r["scenario_family_id"] for r in self.rows}))


if __name__ == "__main__":
    unittest.main()
