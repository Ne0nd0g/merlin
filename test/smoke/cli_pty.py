#!/usr/bin/env python3
"""Drive the actual CLI through a PTY; emit bounded, sanitized control replies.

This helper neither implements file transfer nor treats a displayed success as
proof of delivery. The Go driver independently hashes the actual destinations.
"""
import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
JOB = re.compile(r"Created transfer ([A-Za-z0-9-]+)")
TOKEN = re.compile(r"mt_[0-9a-f-]{36}_[A-Za-z0-9_-]+")


def identity(pid):
    raw = Path(f"/proc/{pid}/stat").read_text()
    fields = raw[raw.rfind(")") + 1:].split()
    return {"pid": pid, "start": fields[19], "exe": os.readlink(f"/proc/{pid}/exe")}


def record(pid, work):
    # A shell-launched child may still be between fork and exec. Pin the start
    # tick while waiting; never adopt a reused PID or an unrelated executable.
    entry = identity(pid)
    start = entry["start"]
    deadline = time.monotonic() + 2
    while not Path(entry["exe"]).resolve().is_relative_to(work.resolve()):
        if time.monotonic() >= deadline:
            raise ValueError("process executable is outside the owned evidence directory")
        time.sleep(0.01)
        entry = identity(pid)
        if entry["start"] != start:
            raise ValueError("process identity changed before exec")
    with (work / "owned-processes.jsonl").open("a") as handle:
        handle.write(json.dumps(entry) + "\n")


def cleanup(work):
    ledger = work / "owned-processes.jsonl"
    if not ledger.exists():
        return
    entries = [json.loads(line) for line in ledger.read_text().splitlines() if line]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for entry in reversed(entries):
            try:
                current = identity(entry["pid"])
                if current != entry:
                    continue
                if not Path(current["exe"]).resolve().is_relative_to(work.resolve()):
                    raise ValueError("refusing cleanup outside owned directory")
                os.kill(entry["pid"], sig)
            except (FileNotFoundError, ProcessLookupError):
                pass
        if sig == signal.SIGTERM:
            time.sleep(0.3)


def read_reply(master, child, command, timeout, legacy=False):
    deadline = time.monotonic() + timeout
    text = ""
    last_data = time.monotonic()
    needs_job = not legacy and command.split(" ", 1)[0] in ("upload", "download")
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError as error:
                if error.errno == errno.EIO:
                    chunk = b""
                else:
                    raise
            if not chunk:
                raise RuntimeError("CLI exited before completing the command")
            text = (text + chunk.decode("utf-8", errors="replace"))[-65536:]
            last_data = time.monotonic()
        clean = ANSI.sub("", text).replace("\r", "")
        match = JOB.search(clean)
        # A created job proves admission even when unrelated asynchronous errors
        # share the prompt. The driver still checks terminal state and bytes.
        rejected = ("upgrade required" in clean.lower() or "[-]" in clean) and not (needs_job and match)
        if not command and "Successfully connected to Merlin server" in clean:
            rejected = False
        if command.startswith("tokens revoke ") and "Automation token revoked" in clean:
            rejected = False
        prompt = "Merlin" in clean and "»" in clean
        if prompt and time.monotonic() - last_data >= 0.15:
            if needs_job and not match and not rejected:
                continue
            # Output remains in-process. Evidence records only the driver event,
            # job ID, counters and independent digest, never raw file contents.
            return {"ok": not rejected and not (needs_job and not match),
                    "job": match.group(1) if match else "",
                    "error": TOKEN.sub("[redacted token]", clean[-2048:]) if rejected or (needs_job and not match) else "",
                    "text": clean[-4096:]}
        if child.poll() is not None:
            raise RuntimeError("CLI exited before returning a prompt")
    raise TimeoutError("CLI command did not return within the fixed PTY deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli")
    parser.add_argument("--addr", default="127.0.0.1:50661")
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--record", type=int)
    parser.add_argument("--cleanup", action="store_true")
    parser.add_argument("--memory-samples", action="store_true")
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    work = args.workdir.resolve()
    if args.record:
        record(args.record, work)
        return
    if args.cleanup:
        cleanup(work)
        return
    if not args.cli:
        parser.error("--cli is required for PTY control")
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    child = subprocess.Popen([args.cli, "-addr", args.addr], cwd=work,
                             stdin=slave, stdout=slave, stderr=slave,
                             start_new_session=True)
    os.close(slave)
    recorder = None
    try:
        record(child.pid, work)
        if args.memory_samples:
            from memory import Recorder
            recorder = Recorder(work, identity)
        for line in sys.stdin:
            issued = False
            try:
                request = json.loads(line)
                command = request.get("command", "")
                if "\n" in command or "\r" in command:
                    raise ValueError("one command per request")
                if command:
                    data = command.encode() + b"\n"
                    if os.write(master, data) != len(data):
                        raise OSError("short PTY command write")
                    issued = True
                response = read_reply(master, child, command, 20, args.legacy)
            except Exception as error:
                response = {"ok": False, "error": str(error)}
            response["issued"] = issued
            print(json.dumps(response), flush=True)
    finally:
        if recorder is not None:
            recorder.stop()
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        os.close(master)


if __name__ == "__main__":
    main()
