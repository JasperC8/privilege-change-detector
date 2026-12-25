import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import privilege as app


class Tests(unittest.TestCase):
    def evaluate(self, stamp="2026-10-12T10:00:00+10:00", event="4732",
                 host="PC-1", actor="alex", member="sam", group="Administrators"):
        with TemporaryDirectory() as folder:
            events = Path(folder) / "events.csv"
            events.write_text("timestamp,event_id,host,actor,member,group\n"
                              f"{stamp},{event},{host},{actor},{member},{group}\n", encoding="utf-8")
            return app.analyse(events, app.DEMO / "approvals.csv")["changes"]

    def test_demo(self):
        result = app.analyse(app.DEMO / "events.csv", app.DEMO / "approvals.csv")
        self.assertEqual([r["priority"] for r in result["changes"]], ["HIGH", "INFO"])
        self.assertIn("CHG-17", app.render(result))

    def test_start_inclusive(self):
        self.assertEqual(self.evaluate()[0]["tickets"], ["CHG-17"])

    def test_end_exclusive(self):
        self.assertEqual(self.evaluate("2026-10-12T01:00:00Z")[0]["tickets"], [])

    def test_case_insensitive(self):
        self.assertEqual(self.evaluate(actor="ALEX", group="ADMINISTRATORS")[0]["priority"], "INFO")

    def test_other_member(self):
        self.assertEqual(self.evaluate(member="riley")[0]["priority"], "HIGH")

    def test_other_actor(self):
        self.assertFalse(self.evaluate(actor="jordan")[0]["tickets"])

    def test_other_host(self):
        self.assertFalse(self.evaluate(host="PC-2")[0]["tickets"])

    def test_normal_group(self):
        self.assertFalse(self.evaluate(group="Staff"))

    def test_unrelated_event(self):
        self.assertFalse(self.evaluate(event="4720"))

    def test_global_group(self):
        self.assertEqual(self.evaluate(event="4728", group="Domain Admins")[0]["priority"], "HIGH")

    def test_after_hours(self):
        self.assertTrue(self.evaluate("2026-10-12T09:00:00Z")[0]["outside_hours"])

    def test_missing_member(self):
        with self.assertRaises(ValueError):
            self.evaluate(member="")


if __name__ == "__main__":
    unittest.main()
