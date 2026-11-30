import json
import tempfile
import time
import unittest
from pathlib import Path

from witness.timing import RunTimer


class TestRunTimer(unittest.TestCase):
    def test_stage_records_elapsed_time(self):
        timer = RunTimer()
        with timer.stage("test_stage"):
            time.sleep(0.01)
        self.assertEqual(len(timer.stages), 1)
        self.assertEqual(timer.stages[0].name, "test_stage")
        self.assertGreater(timer.stages[0].seconds, 0)

    def test_records_stage_even_if_it_raises(self):
        """A stage that fails partway through should still be timed --
        the whole point is getting real data even from failed runs."""
        timer = RunTimer()
        with self.assertRaises(ValueError):
            with timer.stage("failing_stage"):
                raise ValueError("boom")
        self.assertEqual(len(timer.stages), 1)
        self.assertEqual(timer.stages[0].name, "failing_stage")

    def test_write_creates_correct_jsonl_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "timings.jsonl"
            timer = RunTimer(log_path=log_path)
            with timer.stage("stage_a"):
                pass
            with timer.stage("stage_b"):
                pass
            timer.write()

            record = json.loads(log_path.read_text().splitlines()[0])
            self.assertEqual(len(record["stages"]), 2)
            self.assertEqual({s["name"] for s in record["stages"]}, {"stage_a", "stage_b"})
            self.assertAlmostEqual(
                record["total_seconds"], sum(s["seconds"] for s in record["stages"]), places=2
            )

    def test_write_does_nothing_when_no_stages_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "timings.jsonl"
            RunTimer(log_path=log_path).write()
            self.assertFalse(log_path.exists())


if __name__ == "__main__":
    unittest.main()
