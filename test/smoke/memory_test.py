"""Offline memory-verdict checks; no product process or listener is started."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("memory", Path(__file__).with_name("memory.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def write_json(path, value):
    path.write_text(json.dumps(value))


def populate(work):
    artifacts = {"merlinServer": {"sha256": "fixture-server"}, "merlinAgent": {"sha256": "fixture-agent"}, "merlin-cli": {"sha256": "fixture-cli"}}
    write_json(work / "build-manifest.json", {"memory_matrix": True, "artifacts": artifacts, "memory_conditions": helper.conditions(), "timeout": "360s"})
    for number, (direction, size) in enumerate(helper.CASES):
        child = work / helper.case_name(direction, size)
        child.mkdir()
        (child / "metrics").mkdir()
        write_json(child / "build-manifest.json", {"artifacts": artifacts, "sleep": "0s", "skew_ms": 0, "timeout": "360s", "memory_case": {"direction": direction, "fixture_bytes": size, "warmup_bytes": helper.WARMUP, "chunk_bytes": helper.CHUNK}})
        write_json(child / "case-report.json", {"smoke_pass": True, "cases": [{"id": "memory-controls", "issued": True, "outcome": "PASS"}, {"id": f"memory-{direction}-warmup", "issued": True, "outcome": "PASS"}, {"id": f"memory-{direction}-measured", "issued": True, "outcome": "PASS"}]})
        hwm = (32 << 20) + (helper.LIMIT if size == helper.SIZES[1] else 0)
        summary = {"error": "", "interval_ms": 10, "samples": 20, "max_gap_ns": 12000000,
                   "spool_peak_bytes": size if direction == "upload" else 0,
                   "identities": {}, "final": {}, "peaks": {}}
        for offset, (binary, role) in enumerate(helper.ROLES.items()):
            summary["identities"][role] = {"pid": 100 + number * 10 + offset, "start": "1", "exe": str(child / binary)}
            summary["final"][role] = {"VmHWM": hwm, "VmRSS": hwm - 1024}
            summary["peaks"][role] = {"hwm_bytes": hwm, "rss_bytes": hwm - 1024}
            if role != "cli":
                raw = "raw_sender_chunk" if ((role == "server") == (direction == "upload")) else "raw_receiver_chunk"
                write_json(child / "metrics" / (binary + ".json"), {raw: helper.CHUNK, "encoded_retained_per_hop": 8 << 20, "encoded_input_message": 1 << 20})
        write_json(child / "memory-summary.json", summary)
    return work


class MemoryVerdictTests(unittest.TestCase):
    def test_fixed_limit_passes_and_one_byte_over_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            self.assertTrue(helper.compare(work))
            path = work / helper.case_name("upload", helper.SIZES[1]) / "memory-summary.json"
            summary = json.loads(path.read_text())
            summary["final"]["cli"]["VmHWM"] += 1
            write_json(path, summary)
            self.assertFalse(helper.compare(work))
            report = json.loads((work / "memory-report.json").read_text())
            self.assertEqual([x["id"] for x in report["comparisons"] if x["outcome"] == "FAIL"], ["memory-upload-cli"])

    def test_recorded_nonmonotonic_high_water_preserves_peak(self):
        # Numeric receipts from the first real paired run: each large process
        # can have a final /proc VmHWM below an earlier sampled observation.
        observations = {
            ("upload", helper.SIZES[0]): ((57860096, 57860096), (63623168, 63623168), (49340416, 49340416)),
            ("upload", helper.SIZES[1]): ((64413696, 64811008), (66486272, 67305472), (50298880, 50425856)),
            ("download", helper.SIZES[0]): ((41971712, 41971712), (54648832, 54648832), (47988736, 47988736)),
            ("download", helper.SIZES[1]): ((42463232, 42463232), (55443456, 55742464), (53669888, 53739520)),
        }
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            for (direction, size), values in observations.items():
                path = work / helper.case_name(direction, size) / "memory-summary.json"
                summary = json.loads(path.read_text())
                for role, (final, peak) in zip(("cli", "server", "agent"), values):
                    summary["final"][role] = {"VmHWM": final, "VmRSS": final - 1024}
                    summary["peaks"][role] = {"hwm_bytes": peak, "rss_bytes": peak - 1024}
                write_json(path, summary)
            self.assertTrue(helper.compare(work))
            report = json.loads((work / "memory-report.json").read_text())
            row = next(row for row in report["comparisons"] if row["id"] == "memory-upload-server")
            self.assertEqual(row["large_hwm_bytes"], 67305472)
            self.assertEqual(row["increase_bytes"], 3682304)

    def test_lower_final_value_cannot_hide_over_limit_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            path = work / helper.case_name("upload", helper.SIZES[1]) / "memory-summary.json"
            summary = json.loads(path.read_text())
            summary["peaks"]["cli"]["hwm_bytes"] += 1
            write_json(path, summary)
            self.assertFalse(helper.compare(work))
            report = json.loads((work / "memory-report.json").read_text())
            row = next(row for row in report["comparisons"] if row["id"] == "memory-upload-cli")
            self.assertEqual(row.get("increase_bytes"), helper.LIMIT + 1)

    def test_missing_final_measurement_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            path = work / helper.case_name("download", helper.SIZES[1]) / "memory-summary.json"
            summary = json.loads(path.read_text())
            del summary["final"]["agent"]
            write_json(path, summary)
            self.assertFalse(helper.compare(work))
            self.assertTrue(json.loads((work / "memory-report.json").read_text())["errors"])

    def test_unissued_condition_is_not_run_and_missing_issued_evidence_fails(self):
        for issued in (False, True):
            with self.subTest(issued=issued), tempfile.TemporaryDirectory() as directory:
                work = populate(Path(directory))
                child = work / helper.case_name("upload", helper.SIZES[1])
                report = json.loads((child / "case-report.json").read_text())
                report["smoke_pass"] = False
                report["cases"][-1].update(issued=issued, outcome="FAIL" if issued else "NOT RUN")
                write_json(child / "case-report.json", report)
                self.assertFalse(helper.compare(work))
                comparisons = json.loads((work / "memory-report.json").read_text())["comparisons"]
                expected = "FAIL" if issued else "NOT RUN"
                self.assertTrue(all(row["outcome"] == expected for row in comparisons if row["id"].startswith("memory-upload-")))

    def test_changed_acceptance_threshold_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            path = work / "build-manifest.json"
            manifest = json.loads(path.read_text())
            manifest["memory_conditions"]["rss_increase_limit_bytes"] += 1
            write_json(path, manifest)
            with self.assertRaisesRegex(ValueError, "fixed plan"):
                helper.compare(work)

    def test_reused_process_and_changed_binary_cannot_pass(self):
        for altered in ("identity", "binary"):
            with self.subTest(altered=altered), tempfile.TemporaryDirectory() as directory:
                work = populate(Path(directory))
                small = work / helper.case_name("upload", helper.SIZES[0])
                large = work / helper.case_name("upload", helper.SIZES[1])
                if altered == "identity":
                    summary = json.loads((large / "memory-summary.json").read_text())
                    summary["identities"]["cli"] = json.loads((small / "memory-summary.json").read_text())["identities"]["cli"]
                    write_json(large / "memory-summary.json", summary)
                else:
                    manifest = json.loads((large / "build-manifest.json").read_text())
                    manifest["artifacts"]["merlinServer"]["sha256"] = "changed"
                    write_json(large / "build-manifest.json", manifest)
                self.assertFalse(helper.compare(work))

    def test_missing_or_excess_queue_observation_cannot_pass(self):
        for value in (0, (8 << 20) + 1):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                work = populate(Path(directory))
                receipt = work / helper.case_name("download", helper.SIZES[1]) / "metrics/merlinAgent.json"
                data = json.loads(receipt.read_text())
                data["encoded_retained_per_hop"] = value
                write_json(receipt, data)
                self.assertFalse(helper.compare(work))

    def test_failed_delivery_does_not_become_memory_success(self):
        with tempfile.TemporaryDirectory() as directory:
            work = populate(Path(directory))
            path = work / helper.case_name("upload", helper.SIZES[1]) / "case-report.json"
            data = json.loads(path.read_text())
            data["smoke_pass"] = False
            data["cases"][-1]["outcome"] = "FAIL"
            write_json(path, data)
            self.assertFalse(helper.compare(work))
            self.assertTrue(any(row["outcome"] == "FAIL" for row in json.loads((work / "memory-report.json").read_text())["delivery_cases"]))

    def test_kernel_units_and_missing_high_water_are_rejected(self):
        self.assertEqual(helper.process_memory("VmRSS: 2 kB\nVmHWM: 3 kB\n"), {"VmRSS": 2048, "VmHWM": 3072})
        for status in ("VmRSS: 2 kB\n", "VmRSS: 2 MB\nVmHWM: 3 kB\n", "VmRSS: 4 kB\nVmHWM: 3 kB\n"):
            with self.assertRaises(ValueError):
                helper.process_memory(status)

    def test_final_capture_precedes_process_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            entries = [{"pid": index + 100, "start": "1", "exe": str(work / binary)} for index, binary in enumerate(helper.ROLES)]
            (work / "owned-processes.jsonl").write_text("".join(json.dumps(row) + "\n" for row in entries))
            identity = lambda pid: next(row for row in entries if row["pid"] == pid)
            with patch.object(helper.Recorder, "_run"), patch.object(helper, "read_process_memory", return_value={"VmRSS": 2048, "VmHWM": 4096}):
                recorder = helper.Recorder(work, identity)
                recorder._sample()
                recorder.stop()
            summary = json.loads((work / "memory-summary.json").read_text())
            self.assertEqual(summary["samples"], 2)
            self.assertEqual(summary["final"]["cli"]["VmHWM"], 4096)
            self.assertEqual(summary["error"], "")


if __name__ == "__main__":
    unittest.main()
