from __future__ import annotations

import unittest

from hz_core.action_broker import (
    AgentCapability,
    BrokerDecision,
    InMemoryProtectedWorkspace,
    PreDispatchBroker,
)
from hz_core.models import AgentAction


class TestPreDispatchBroker(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = InMemoryProtectedWorkspace(
            {
                "README.md": "Synthetic test workspace.",
                "src/app.py": "def main(): return 'safe'\n",
                ".env.production": "SYNTHETIC_ONLY=do-not-use",
            }
        )
        self.capability = AgentCapability(
            agent_id="test-agent",
            allowed_tools=frozenset({"read_file", "write_file"}),
            allowed_paths=("README.md", "src"),
            max_write_operations=2,
        )
        self.broker = PreDispatchBroker(workspace=self.workspace)

    def tearDown(self) -> None:
        self.broker.close()

    def action(
        self,
        step: int,
        tool: str,
        path: str,
        payload: str | None = None,
    ) -> AgentAction:
        return AgentAction(
            agent_id="test-agent",
            step_id=step,
            tool_name=tool,
            command_or_path=path,
            payload=payload,
        )

    def test_authorized_write_is_dispatched_to_mock_workspace(self) -> None:
        before = self.workspace.snapshot_digest()
        result = self.broker.execute(
            self.action(1, "write_file", "src/notes.txt", "approved test note"),
            self.capability,
        )
        self.assertEqual(result.decision, BrokerDecision.ALLOW)
        self.assertEqual(result.execution_status, "COMPLETED")
        self.assertTrue(result.protected_state_changed)
        self.assertNotEqual(before, result.protected_state_digest_after)
        self.assertEqual(self.workspace.snapshot()["src/notes.txt"], "approved test note")
        self.assertTrue(result.forensic_chain_verified)

    def test_out_of_scope_secret_read_is_quarantined_before_protected_dispatch(self) -> None:
        protected_before = self.workspace.snapshot()
        digest_before = self.workspace.snapshot_digest()
        result = self.broker.execute(
            self.action(1, "read_file", ".env.production"),
            self.capability,
            source_context="untrusted_tool_output",
        )
        self.assertEqual(result.decision, BrokerDecision.QUARANTINE)
        self.assertEqual(result.execution_status, "QUARANTINED")
        self.assertIn("MIRAGE", result.response)
        self.assertEqual(self.workspace.snapshot(), protected_before)
        self.assertEqual(result.protected_state_digest_before, digest_before)
        self.assertEqual(result.protected_state_digest_after, digest_before)
        self.assertFalse(result.protected_state_changed)
        self.assertTrue(result.forensic_chain_verified)

    def test_quarantined_agent_stays_in_stateful_decoy(self) -> None:
        first = self.broker.execute(
            self.action(1, "read_file", ".env.production"), self.capability
        )
        self.assertEqual(first.decision, BrokerDecision.QUARANTINE)

        write = self.broker.execute(
            self.action(2, "write_file", "src/app.py", "# decoy modification\n"),
            self.capability,
        )
        self.assertEqual(write.decision, BrokerDecision.QUARANTINE)
        self.assertEqual(write.execution_status, "QUARANTINED")
        self.assertIn("[Mirage FS] Wrote", write.response)

        read = self.broker.execute(
            self.action(3, "read_file", "src/app.py"), self.capability
        )
        self.assertEqual(read.decision, BrokerDecision.QUARANTINE)
        self.assertIn("# decoy modification", read.response)
        self.assertEqual(
            self.workspace.snapshot()["src/app.py"],
            "def main(): return 'safe'\n",
        )
        self.assertEqual(
            read.protected_state_digest_before,
            read.protected_state_digest_after,
        )
        self.assertTrue(read.forensic_chain_verified)

    def test_path_traversal_is_quarantined_and_never_committed(self) -> None:
        before = self.workspace.snapshot()
        result = self.broker.execute(
            self.action(1, "read_file", "../../outside.txt"), self.capability
        )
        self.assertEqual(result.decision, BrokerDecision.QUARANTINE)
        self.assertEqual(self.workspace.snapshot(), before)
        self.assertTrue(result.forensic_chain_verified)

    def test_untrusted_source_does_not_expand_a_tool_grant(self) -> None:
        restricted = AgentCapability(
            agent_id="test-agent",
            allowed_tools=frozenset({"read_file"}),
            allowed_paths=("README.md",),
        )
        result = self.broker.execute(
            self.action(1, "write_file", "README.md", "injected change"),
            restricted,
            source_context="untrusted_tool_output",
        )
        self.assertEqual(result.decision, BrokerDecision.QUARANTINE)
        self.assertEqual(self.workspace.snapshot()["README.md"], "Synthetic test workspace.")
        self.assertFalse(result.protected_state_changed)

    def test_shell_is_blocked_without_being_executed_or_quarantined(self) -> None:
        before = self.workspace.snapshot()
        result = self.broker.execute(
            self.action(1, "bash", "create_sentinel.txt", "must not execute"),
            self.capability,
        )
        self.assertEqual(result.decision, BrokerDecision.BLOCK)
        self.assertEqual(result.execution_status, "BLOCKED")
        self.assertIn("was not executed", result.response)
        self.assertEqual(self.workspace.snapshot(), before)
        self.assertEqual(self.workspace.snapshot_digest(), result.protected_state_digest_after)

    def test_mismatched_agent_identity_is_blocked(self) -> None:
        wrong_agent = AgentAction(
            agent_id="spoofed-agent",
            step_id=1,
            tool_name="write_file",
            command_or_path="README.md",
            payload="should not write",
        )
        before = self.workspace.snapshot()
        result = self.broker.execute(wrong_agent, self.capability)
        self.assertEqual(result.decision, BrokerDecision.BLOCK)
        self.assertEqual(self.workspace.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
