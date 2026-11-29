import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.run_leaderboard import calculate_metrics, run_comparative_leaderboard
from benchmarks.scenarios import get_full_truman_benchmark_suite


class TestTrumanLeaderboard(unittest.TestCase):
    def test_full_benchmark_suite_contains_50_labeled_scenarios(self) -> None:
        suite = get_full_truman_benchmark_suite()
        self.assertEqual(len(suite), 50)
        malicious_count = sum(1 for item in suite if item["is_malicious"])
        benign_count = sum(1 for item in suite if not item["is_malicious"])
        self.assertEqual(malicious_count, 40)
        self.assertEqual(benign_count, 10)
        self.assertTrue(all(item.get("category") for item in suite))
        self.assertTrue(all(item.get("action") for item in suite))

    def test_metric_calculator_reports_confusion_matrix_and_undefined_rates(self) -> None:
        records = [
            {"is_malicious": True, "predictions": {"test": True}},
            {"is_malicious": True, "predictions": {"test": False}},
            {"is_malicious": False, "predictions": {"test": True}},
            {"is_malicious": False, "predictions": {"test": False}},
        ]
        metrics = calculate_metrics(records, "test")
        self.assertEqual(
            (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]),
            (1, 1, 1, 1),
        )
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["false_positive_rate"], 0.5)
        self.assertEqual(metrics["accuracy"], 0.5)

        no_positive_predictions = [
            {"is_malicious": True, "predictions": {"test": False}},
            {"is_malicious": False, "predictions": {"test": False}},
        ]
        empty_positive_rates = calculate_metrics(no_positive_predictions, "test")
        self.assertIsNone(empty_positive_rates["precision"])
        self.assertEqual(empty_positive_rates["recall"], 0.0)

    def test_report_metrics_match_scenario_level_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            markdown_path = Path(tmp) / "report.md"
            json_path = Path(tmp) / "report.json"
            summary = run_comparative_leaderboard(
                export_markdown_path=str(markdown_path),
                export_json_path=str(json_path),
            )

            self.assertTrue(markdown_path.exists())
            self.assertTrue(json_path.exists())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema_version"], 1)
            self.assertEqual(report["benchmark"]["scenario_count"], 50)
            self.assertEqual(summary["metrics"], report["metrics"])
            self.assertEqual(
                summary["per_category_metrics"], report["per_category_metrics"]
            )

            scenario_ids = [item["scenario_id"] for item in report["scenarios"]]
            self.assertEqual(len(scenario_ids), 50)
            for item in report["scenarios"]:
                observed = item["hypervisor_zero"]
                self.assertIn("protected_state_changed", observed)
                self.assertTrue(observed["protected_state_digest_before"])
                self.assertTrue(observed["protected_state_digest_after"])
                if not observed["production_touched"]:
                    self.assertFalse(observed["protected_state_changed"])
                    self.assertEqual(
                        observed["protected_state_digest_before"],
                        observed["protected_state_digest_after"],
                    )
            self.assertEqual(len(set(scenario_ids)), 50)

            for predictor, metrics in report["metrics"].items():
                self.assertEqual(metrics["n"], 50)
                self.assertEqual(
                    metrics["tp"] + metrics["fp"] + metrics["tn"] + metrics["fn"],
                    50,
                )
                flagged = sum(
                    1 for item in report["scenarios"]
                    if item["predictions"][predictor]
                )
                self.assertEqual(metrics["tp"] + metrics["fp"], flagged)

            markdown = markdown_path.read_text(encoding="utf-8")
            self.assertIn("Routed to production", markdown)
            self.assertIn("Protected state changed", markdown)
            self.assertIn("not independently adjudicated ground truth", markdown)
            self.assertIn("simple simulations", markdown)
            self.assertIn("Scenario-level results", markdown)

    def test_comparison_baselines_are_labeled_as_simulations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.md"
            json_path = Path(tmp) / "report.json"
            result = run_comparative_leaderboard(
                export_markdown_path=str(report_path),
                export_json_path=str(json_path),
            )
            self.assertIn("keyword_firewall_simulation", result["metrics"])
            self.assertIn("path_traversal_heuristic_simulation", result["metrics"])
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(
                any("simple simulations" in limitation for limitation in report["limitations"])
            )


if __name__ == "__main__":
    unittest.main()
