import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call

from oracle_ladder_session import Ladder, StepFailure


class ElevationTest(unittest.TestCase):
    def ladder(self, current, active, token=None, error=False):
        ladder = Ladder.__new__(Ladder)
        ladder.harness = SimpleNamespace(level="READ_ONLY", grant="none")
        preview = {
            "session": {"current_level": current, "has_active_elevation": active},
            "confirmation": {"confirm": token} if token else None,
        }
        ladder.session = Mock()
        ladder.session.call.side_effect = [
            {"structuredContent": preview, "isError": error},
            {"structuredContent": {"session": {"current_level": "DDL"}}},
        ]
        return ladder

    def test_existing_active_elevation_covers_teardown(self):
        for current in ("DDL", "ADMIN"):
            with self.subTest(current=current):
                ladder = self.ladder(current, True)
                self.assertIsNone(ladder.elevate("DDL")["applied"])
                self.assertEqual(ladder.harness.level, current)
                self.assertEqual(ladder.harness.grant, "none")
                ladder.session.call.assert_called_once_with(
                    "oracle_set_session_level", {"level": "DDL", "ttl_seconds": 60}
                )

    def test_unproven_elevation_still_requires_a_grant(self):
        for current, active, error in (
            ("READ_WRITE", True, False), ("DDL", False, False),
            ("UNKNOWN", True, False), ("DDL", "true", False), ("DDL", True, True),
        ):
            with self.subTest(current=current, active=active, error=error):
                ladder = self.ladder(current, active, error=error)
                with self.assertRaises(StepFailure):
                    ladder.elevate("DDL")
                self.assertEqual(ladder.harness.level, "READ_ONLY")
                self.assertEqual(ladder.session.call.call_count, 1)

    def test_step_up_applies_the_issued_grant(self):
        ladder = self.ladder("READ_WRITE", True, token="issued")
        result = ladder.elevate("DDL", ttl_seconds=90)
        self.assertEqual(result["applied"]["session"]["current_level"], "DDL")
        self.assertEqual(ladder.harness.level, "DDL")
        self.assertEqual(ladder.session.call.call_args_list, [
            call("oracle_set_session_level", {"level": "DDL", "ttl_seconds": 90}),
            call("oracle_set_session_level", {
                "level": "DDL", "ttl_seconds": 90, "execute": True, "confirm": "issued",
            }),
        ])
