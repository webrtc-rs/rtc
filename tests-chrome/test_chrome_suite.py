"""Failure controls. Run from either repo root with its checked-out manifest."""
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import date
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import chrome_suite as suite


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = tomllib.loads(Path("tests-chrome/coverage.toml").read_text())
        cls.cases = suite.inventory(cls.plan)

    def test_missing_target_feature_and_duplicate_id(self):
        for change in ("missing", "feature", "duplicate"):
            with self.subTest(change=change):
                plan = deepcopy(self.plan)
                first = plan["examples"]["A01"]
                if change == "feature":
                    first["features"] = ["not-a-feature"]
                elif change == "missing":
                    del plan["examples"]["A01"]
                else:
                    first["cases"][1]["id"] = first["cases"][0]["id"]
                with self.assertRaises(ValueError):
                    suite.inventory(plan)

    def test_no_empty_or_duplicate_discovery(self):
        for actual in ([], ["b"], ["a", "a"]):
            with self.assertRaises(ValueError):
                suite.compare("test", ["a"], actual)

    def test_source_drift_and_expired_exception(self):
        with self.assertRaises(ValueError):
            suite.validate_sources({"demo": "old"}, {"demo": "new"})
        gaps = deepcopy(self.plan["gaps"])
        gaps["hevc"]["expires"] = date(2000, 1, 1)
        with self.assertRaises(ValueError):
            suite.validate_gaps(gaps)

    def test_incomplete_or_wrong_execution(self):
        row = dict(test="x::demo", proof="browser")
        log = "test x::demo ... CHROME_STARTED x\nok\ntest result: ok. 1 passed;"
        self.assertEqual(suite.classify(row, log, 0)[0], "browser")
        for bad in ("", log + log, log.replace("x::demo", "x::other"),
                    log.replace("CHROME_STARTED", ""), log.replace("1 passed", "0 passed")):
            self.assertEqual(suite.classify(row, bad, 0)[0], "failed")
        self.assertEqual(suite.classify(row, log, 1)[0], "failed")
        self.assertEqual(suite.classify(row, log + "\nCHROME_UNSUPPORTED HEVC", 0)[0], "unsupported")
        row["variants"] = ["layer-a", "layer-b"]
        log += "\nCHROME_VARIANT layer-a\n"
        self.assertEqual(suite.classify(row, log, 0)[0], "failed")
        self.assertEqual(suite.classify(row, log + "CHROME_VARIANT layer-b\n", 0)[0], "browser")

    def test_wrong_or_missing_dtls_version(self):
        row = dict(test="x::demo", proof="browser")
        log = "test x::demo ... CHROME_STARTED x\nok\ntest result: ok. 1 passed;"
        for dtls, version in suite.DTLS.items():
            seen = log + f"\nCHROME_DTLS {version}\n"
            other = {"FEFD": "FEFC", "FEFC": "FEFD"}[version]
            with self.subTest(dtls=dtls):
                self.assertEqual(suite.classify(row, seen, 0, dtls)[0], "browser")
                self.assertEqual(suite.classify(row, log, 0, dtls)[0], "failed")
                self.assertEqual(suite.classify(row, seen + f"CHROME_DTLS {other}\n", 0, dtls)[0], "failed")

    def test_hardware_and_native_exceptions_are_narrow(self):
        hevc = dict(proof="browser", gap="hevc")
        self.assertFalse(suite.mandatory_failure(hevc, "unsupported", False))
        self.assertTrue(suite.mandatory_failure(hevc, "unsupported", True))
        self.assertTrue(suite.mandatory_failure(hevc, "failed", False))
        self.assertTrue(suite.mandatory_failure(dict(proof="browser"), "unsupported", False))
        self.assertTrue(suite.mandatory_failure(self.cases[suite.PAIR], "browser", False))

    def test_aggregate_rejects_incomplete_wrong_and_stale_results(self):
        revision = suite.revision(self.plan["package"])
        with TemporaryDirectory() as temp, redirect_stdout(io.StringIO()), patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": ""}):
            directory = Path(temp)
            for lane in ["api", *suite.GROUPS]:
                report = dict(revision, browser="test", os="test", provider="ring", results=[])
                for row in self.cases.values():
                    if row["lane"] != lane:
                        continue
                    targets = [row["target"]]
                    if "paired" in row:
                        targets.append(row["paired"]["target"])
                    report["results"].extend(dict(
                        test=row["test"], id=row["id"], suite=row["suite"], scenarios=suite.scenario_ids(row), targets=targets,
                        runtime=row["runtime"], seed=417, dtls=dtls, lane=lane, started=True, completed=True,
                        variants={v: "passed" for v in row.get("variants", [])},
                        outcome=row["proof"], reason="")
                        for dtls in suite.dtls_modes(row, [suite.PLANNED]))
                suite.save(directory / f"{lane}.json", report)
            suite.aggregate(directory, self.plan, self.cases)
            path = directory / "A.json"
            original = json.loads(path.read_text())
            for issue in ("sha", "rtc_sha", "missing", "duplicate", "failed", "blocked", "interrupted", "dtls12", "dtls13"):
                bad = deepcopy(original)
                rows = bad["results"]
                if issue in revision:
                    bad[issue] = "wrong"
                elif issue == "missing":
                    rows.pop()
                elif issue in ("dtls12", "dtls13"):
                    self.assertTrue(any(r["dtls"] == issue for r in rows))
                    bad["results"] = [r for r in rows if r["dtls"] != issue]
                elif issue == "duplicate":
                    rows.append(rows[0])
                elif issue == "interrupted":
                    rows[0]["completed"] = False
                else:
                    rows[0]["outcome"] = issue
                suite.save(path, bad)
                with self.subTest(issue=issue), self.assertRaises(ValueError):
                    suite.aggregate(directory, self.plan, self.cases)


if __name__ == "__main__":
    unittest.main()
