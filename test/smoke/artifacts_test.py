"""Exercise verdict handling on disk fixtures; this does not run live smoke."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("artifacts", Path(__file__).with_name("artifacts.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class ReportTests(unittest.TestCase):
    def test_independent_hash_detects_wrong_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source, dest = work / "source", work / "destination"
            source.write_bytes(b"real")
            dest.write_bytes(b"fake")
            manifest = {"scope":"fixture", "baseline":False, "file_transfers":True, "cases":["delivery","unissued"],"fixture_bytes":4}
            (work / "build-manifest.json").write_text(json.dumps(manifest))
            row = {"id":"delivery","issued":True,"outcome":"PASS","source":str(source),"destination":str(dest),"sha256":hashlib.sha256(b"real").hexdigest()}
            (work / "transfer-cases.jsonl").write_text(json.dumps(row)+"\n")
            with patch("sys.argv", ["artifacts.py", str(work), "--report"]):
                with self.assertRaises(SystemExit):
                    helper.main()
            report = json.loads((work / "case-report.json").read_text())
            self.assertEqual([r["outcome"] for r in report["cases"]], ["FAIL","NOT RUN"])
            self.assertFalse(report["smoke_pass"])
            dest.write_bytes(b"real")
            manifest["cases"] = ["delivery"]
            (work / "build-manifest.json").write_text(json.dumps(manifest))
            with patch("sys.argv", ["artifacts.py", str(work), "--report"]):
                helper.main()
            self.assertTrue(json.loads((work / "case-report.json").read_text())["smoke_pass"])

    def test_generated_file_requires_removed_source_and_verified_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source, dest = work / "generated-source", work / "generated-destination"
            dest.write_bytes(b"real")
            manifest = {"scope":"generated fixture", "baseline":False, "file_transfers":True,
                        "cases":["generated-file"], "fixture_bytes":4}
            (work / "build-manifest.json").write_text(json.dumps(manifest))
            row = {"id":"generated-file", "issued":True, "outcome":"PASS", "source":str(source),
                   "destination":str(dest), "sha256":hashlib.sha256(b"real").hexdigest()}
            (work / "transfer-cases.jsonl").write_text(json.dumps(row)+"\n")
            with patch("sys.argv", ["artifacts.py", str(work), "--report"]):
                helper.main()
            self.assertTrue(json.loads((work / "case-report.json").read_text())["smoke_pass"])
            source.write_bytes(b"real")
            with patch("sys.argv", ["artifacts.py", str(work), "--report"]):
                with self.assertRaises(SystemExit):
                    helper.main()
            self.assertFalse(json.loads((work / "case-report.json").read_text())["smoke_pass"])

    def test_verify_refuses_changed_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            executable = work / "fixture-binary"
            executable.write_bytes(b"before")
            (work / "build-manifest.json").write_text(json.dumps({"artifacts":{"fixture-binary":{"sha256":helper.digest(executable)}}}))
            executable.write_bytes(b"after")
            with patch("sys.argv", ["artifacts.py", str(work), "--verify"]):
                with self.assertRaisesRegex(SystemExit, "artifact changed"):
                    helper.main()


if __name__ == "__main__":
    unittest.main()
