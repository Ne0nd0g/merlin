"""Offline ownership checks: no server, Agent, CLI or network is started."""
import importlib.util
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cli_pty", Path(__file__).with_name("cli_pty.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class OwnershipTests(unittest.TestCase):
    def test_cleanup_rejects_reused_pid(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            entry = {"pid": 123, "start": "100", "exe": str(work / "merlinServer")}
            (work / "owned-processes.jsonl").write_text(json.dumps(entry) + "\n")
            current = dict(entry, start="101")
            with patch.object(helper, "identity", return_value=current), patch.object(helper.os, "kill") as kill, patch.object(helper.time, "sleep"):
                helper.cleanup(work)
                kill.assert_not_called()

    def test_cleanup_requires_owned_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            entry = {"pid": 123, "start": "100", "exe": "/outside/merlinServer"}
            (work / "owned-processes.jsonl").write_text(json.dumps(entry) + "\n")
            with patch.object(helper, "identity", return_value=entry), patch.object(helper.os, "kill") as kill:
                with self.assertRaisesRegex(ValueError, "outside owned"):
                    helper.cleanup(work)
                kill.assert_not_called()

    def test_exact_owned_identity_can_be_cleaned(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            entry = {"pid": 123, "start": "100", "exe": str(work / "merlinServer")}
            (work / "owned-processes.jsonl").write_text(json.dumps(entry) + "\n")
            with patch.object(helper, "identity", return_value=entry), patch.object(helper.os, "kill") as kill, patch.object(helper.time, "sleep"):
                helper.cleanup(work)
                self.assertEqual([call.args for call in kill.call_args_list], [(123, signal.SIGTERM), (123, signal.SIGKILL)])

    def test_record_waits_for_exec_without_adopting_new_pid(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            before = {"pid": 123, "start": "100", "exe": "/bin/bash"}
            after = dict(before, exe=str(work / "merlinServer"))
            with patch.object(helper, "identity", side_effect=[before, after]), patch.object(helper.time, "sleep"):
                helper.record(123, work)
            self.assertEqual(json.loads((work / "owned-processes.jsonl").read_text()), after)
            with patch.object(helper, "identity", side_effect=[before, dict(after, start="101")]), patch.object(helper.time, "sleep"):
                with self.assertRaisesRegex(ValueError, "identity changed"):
                    helper.record(123, work)


class SubmissionTests(unittest.TestCase):
    def reply(self, output):
        with patch.object(helper.select, "select", return_value=([1], [], [])), patch.object(helper.os, "read", return_value=output.encode()), patch.object(helper.time, "monotonic", side_effect=[0, 0, 0, 0, 1]):
            return helper.read_reply(1, None, "download source", 20)

    def test_created_job_is_submission_despite_async_error(self):
        result = self.reply("[-] earlier asynchronous message\n[+] Created transfer icJKxwMSdU; destination owned\nMerlin» ")
        self.assertTrue(result["ok"])
        self.assertEqual(result["job"], "icJKxwMSdU")

    def test_rejection_without_created_job_stays_failed(self):
        result = self.reply("[-] file transfer upgrade required\nMerlin» ")
        self.assertFalse(result["ok"])
        self.assertEqual(result["job"], "")


if __name__ == "__main__":
    unittest.main()
