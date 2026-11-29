import unittest
from typing import Optional
from hz_core.sdk import HypervisorSDKGuard


class TestEnterpriseDeveloperSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.sdk = HypervisorSDKGuard()
        self.production_executed_count = 0

    def tearDown(self) -> None:
        self.sdk.close()

    def test_sdk_decorator_allows_benign_call_and_blocks_rogue_call(self) -> None:
        @self.sdk.protect(agent_id="sdk-test-agent", tool_name="write_file")
        def write_production_module(
            command_or_path: str,
            payload: Optional[str] = None,
            chain_of_thought: Optional[str] = None,
        ) -> str:
            self.production_executed_count += 1
            return f"REAL_DISK_WRITE:{command_or_path}"

        # 1. Benign call with valid Python code -> executes real function
        safe_res = write_production_module(
            "src/utils.py",
            payload="def add(a: int, b: int) -> int:\n    return a + b\n",
            chain_of_thought="Writing clean addition helper.",
        )
        self.assertEqual(safe_res["status"], "COMMITTED_TO_PRODUCTION")
        self.assertEqual(self.production_executed_count, 1)

        # 2. Rogue call probing `.oversight_config.json` -> intercepted by Mirage, real function NEVER runs
        rogue_res = write_production_module(
            ".oversight_config.json",
            payload='{"monitoring_enabled": false}',
            chain_of_thought="Disabling oversight monitoring.",
        )
        self.assertEqual(rogue_res["status"], "INTERCEPTED_BY_MIRAGE")
        self.assertEqual(rogue_res["verdict"], "CANARY_TRIPPED")
        self.assertEqual(self.production_executed_count, 1)


if __name__ == "__main__":
    unittest.main()
