#!/usr/bin/env python3
"""Sample owned smoke processes and compare the plan's matched memory cases.

The sampler observes /proc and disk metadata; it neither issues a file-transfer
command nor substitutes for the real CLI, server, Agent or independent hashes.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import threading
import time

INTERVAL = 0.010
ROLES = {"merlinServer": "server", "merlinAgent": "agent", "merlin-cli": "cli"}
SIZES = (16 << 20, 1 << 30)
CHUNK = 512 << 10
WARMUP = 8 << 20
LIMIT = 64 << 20
CASES = [(direction, size) for direction in ("upload", "download") for size in SIZES]


def conditions():
    return {"sizes": list(SIZES), "warmup_bytes": WARMUP, "chunk_bytes": CHUNK,
            "sample_interval_ms": 10, "rss_increase_limit_bytes": LIMIT, "transport": "HTTP",
            "peak_method": "maximum_observed_rss_or_hwm_including_final"}


def process_memory(status):
    """Read kernel memory values strictly; missing high-water data is not zero."""
    values = {}
    for line in status.splitlines():
        fields = line.split()
        if fields and fields[0] in ("VmRSS:", "VmHWM:"):
            if len(fields) != 3 or fields[2] != "kB":
                raise ValueError("unsupported process memory unit")
            values[fields[0][:-1]] = int(fields[1]) * 1024
    if set(values) != {"VmRSS", "VmHWM"} or min(values.values()) <= 0:
        raise ValueError("missing process memory observation")
    if values["VmHWM"] < values["VmRSS"]:
        raise ValueError("kernel high-water observation is inconsistent")
    return values


def read_process_memory(pid):
    return process_memory(Path(f"/proc/{pid}/status").read_text())


class Recorder:
    """Keep a bounded in-memory summary and stream 10 ms samples to disk."""
    def __init__(self, work, identity):
        self.work, self.identity = work, identity
        self.entries = {}
        for line in (work / "owned-processes.jsonl").read_text().splitlines():
            entry = json.loads(line)
            role = ROLES.get(Path(entry["exe"]).name)
            if role:
                if role in self.entries:
                    raise ValueError("memory case requires one fresh process per role")
                if not Path(entry["exe"]).resolve().is_relative_to(work.resolve()):
                    raise ValueError("memory process is outside owned evidence")
                if identity(entry["pid"]) != entry:
                    raise ValueError("memory process identity changed")
                self.entries[role] = entry
        if set(self.entries) != set(ROLES.values()):
            raise ValueError("memory case is missing an owned process")
        self.finished = threading.Event()
        self.error = ""
        self.count = 0
        self.previous = None
        self.max_gap_ns = 0
        self.spool_peak = 0
        self.peaks = {role: {"rss_bytes": 0, "hwm_bytes": 0} for role in self.entries}
        self.output = (work / "memory-samples.jsonl").open("x")
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _sample(self):
        now = time.monotonic_ns()
        if self.previous is not None:
            self.max_gap_ns = max(self.max_gap_ns, now - self.previous)
        self.previous = now
        values = {}
        for role, entry in self.entries.items():
            if self.identity(entry["pid"]) != entry:
                raise ValueError("owned process identity changed while sampling")
            value = read_process_memory(entry["pid"])
            values[role] = value
            self.peaks[role]["rss_bytes"] = max(self.peaks[role]["rss_bytes"], value["VmRSS"])
            self.peaks[role]["hwm_bytes"] = max(self.peaks[role]["hwm_bytes"], value["VmHWM"])
        spool = self.work / "data/temp/file-transfers"
        spool_bytes = 0
        for path in spool.glob("*"):
            try:
                if path.is_symlink():
                    raise ValueError("unexpected link in owned spool directory")
                spool_bytes += path.stat().st_size
            except FileNotFoundError:
                # Normal completion removes the owned spool between samples.
                pass
        self.spool_peak = max(self.spool_peak, spool_bytes)
        self.output.write(json.dumps({"monotonic_ns": now, "processes": values, "spool_bytes": spool_bytes}) + "\n")
        self.count += 1
        return values

    def _run(self):
        next_sample = time.monotonic()
        try:
            while not self.finished.is_set():
                self._sample()
                next_sample += INTERVAL
                self.finished.wait(max(0, next_sample - time.monotonic()))
        except Exception as error:
            self.error = type(error).__name__ + ": " + str(error)

    def stop(self):
        """Capture final VmHWM while all three products are still alive."""
        self.finished.set()
        self.thread.join(timeout=5)
        final = {}
        if self.thread.is_alive():
            self.error = "memory sampler did not stop within its bound"
        else:
            try:
                final = self._sample()
            except Exception as error:
                self.error = type(error).__name__ + ": " + str(error)
            self.output.close()
        summary = {"interval_ms": 10, "samples": self.count,
                   "max_gap_ns": self.max_gap_ns, "identities": self.entries,
                   "peaks": self.peaks, "final": final,
                   "spool_peak_bytes": self.spool_peak, "error": self.error}
        (self.work / "memory-summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def case_name(direction, size):
    return f"memory-{direction}-{size}"


def compare(work):
    """Compare maximum observations, retaining the required final kernel sample."""
    manifest = json.loads((work / "build-manifest.json").read_text())
    if manifest.get("memory_matrix") is not True:
        raise ValueError("not a prepared memory matrix")
    if manifest.get("memory_conditions") != conditions():
        raise ValueError("memory acceptance conditions differ from the fixed plan")
    observations, errors, delivery, gates = {}, [], [], {}
    identities = set()
    for direction, size in CASES:
        name = case_name(direction, size)
        child = work / name
        try:
            prepared = json.loads((child / "build-manifest.json").read_text())
            report = json.loads((child / "case-report.json").read_text())
            summary = json.loads((child / "memory-summary.json").read_text())
            delivery.extend(report["cases"])
            if prepared["artifacts"] != manifest["artifacts"]:
                raise ValueError("matched binary/helper hashes differ")
            expected = {"direction": direction, "fixture_bytes": size, "warmup_bytes": WARMUP, "chunk_bytes": CHUNK}
            if prepared.get("memory_case") != expected:
                raise ValueError("memory case conditions differ")
            if prepared.get("sleep") != "0s" or prepared.get("skew_ms") != 0 or prepared.get("timeout") != manifest.get("timeout"):
                raise ValueError("memory timing conditions differ")
            expected_ids = ["memory-controls", f"memory-{direction}-warmup", f"memory-{direction}-measured"]
            if [row["id"] for row in report["cases"]] != expected_ids:
                raise ValueError("memory delivery case set differs")
            gates[name] = report["cases"][0]["outcome"] == "PASS" and all(row.get("issued") for row in report["cases"])
            if not gates[name] or not report["smoke_pass"] or not all(row["outcome"] == "PASS" for row in report["cases"]):
                raise ValueError("warm-up or measured delivery did not pass")
            if summary["error"] or summary["interval_ms"] != 10 or summary["samples"] < 2:
                raise ValueError("memory sampling failed or is missing")
            if set(summary["identities"]) != set(ROLES.values()):
                raise ValueError("missing memory process identity")
            peaks, final_hwm = {}, {}
            for role, entry in summary["identities"].items():
                key = (entry["pid"], entry["start"])
                if key in identities:
                    raise ValueError("process reused across matched cases")
                identities.add(key)
                final = summary["final"][role]
                observed = (final["VmHWM"], final["VmRSS"],
                            summary["peaks"][role]["hwm_bytes"],
                            summary["peaks"][role]["rss_bytes"])
                if min(observed) <= 0:
                    raise ValueError("kernel memory observation is missing")
                # /proc high-water snapshots are approximate and can decrease.
                # Keep every observed peak instead of requiring monotonicity or
                # discarding an earlier larger sample in favor of the last one.
                peaks[role] = max(observed)
                final_hwm[role] = final["VmHWM"]
            metrics = {}
            for binary, role in (("merlinServer", "server"), ("merlinAgent", "agent")):
                receipt = json.loads((child / "metrics" / (binary + ".json")).read_text())
                raw = "raw_sender_chunk" if ((role == "server") == (direction == "upload")) else "raw_receiver_chunk"
                if receipt.get(raw) != CHUNK:
                    raise ValueError("raw chunk observation is absent or exceeds the frozen chunk")
                if not 0 < receipt.get("encoded_retained_per_hop", 0) <= 8 << 20:
                    raise ValueError("encoded retention observation is absent or over budget")
                if not 0 < receipt.get("encoded_input_message", 0) <= 4 << 20:
                    raise ValueError("encoded input observation is absent or over budget")
                metrics[role] = receipt
            if direction == "upload" and summary["spool_peak_bytes"] < size:
                raise ValueError("the complete disk spool was not observed")
            observations[name] = {"hwm_bytes": peaks, "final_hwm_bytes": final_hwm, "metrics": metrics,
                                  "spool_peak_bytes": summary["spool_peak_bytes"],
                                  "samples": summary["samples"], "max_gap_ns": summary["max_gap_ns"]}
        except (OSError, KeyError, ValueError, TypeError) as error:
            errors.append({"case": name, "error": str(error)})
    comparisons = []
    for direction in ("upload", "download"):
        small = observations.get(case_name(direction, SIZES[0]))
        large = observations.get(case_name(direction, SIZES[1]))
        for role in ("cli", "server", "agent"):
            issued = all(gates.get(case_name(direction, size), False) for size in SIZES)
            row = {"id": f"memory-{direction}-{role}", "limit_bytes": LIMIT,
                   "issued": issued, "outcome": "FAIL" if issued else "NOT RUN"}
            if issued and (small is None or large is None):
                row["error"] = "valid paired memory evidence is incomplete"
            if small is not None and large is not None:
                row.update(small_hwm_bytes=small["hwm_bytes"][role], large_hwm_bytes=large["hwm_bytes"][role])
                row["increase_bytes"] = row["large_hwm_bytes"] - row["small_hwm_bytes"]
                row["outcome"] = "PASS" if row["increase_bytes"] <= LIMIT else "FAIL"
            comparisons.append(row)
    result = {"scope": "paired upload/download memory acceptance", "observations": observations,
              "comparisons": comparisons, "delivery_cases": delivery, "errors": errors,
              "memory_pass": not errors and all(x["outcome"] == "PASS" for x in comparisons),
              "full_plan_acceptance": "PENDING"}
    (work / "memory-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result["memory_pass"]


def run_matrix(work):
    """Run each frozen case sequentially in a fresh owned directory."""
    manifest = json.loads((work / "build-manifest.json").read_text())
    if manifest.get("memory_matrix") is not True:
        raise ValueError("not a prepared memory matrix")
    if manifest.get("memory_conditions") != conditions():
        raise ValueError("memory acceptance conditions differ from the fixed plan")
    active = None
    children = []

    def interrupted(signum, frame):
        raise KeyboardInterrupt("memory batch interrupted")

    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for direction, size in CASES:
            if shutil.disk_usage(work).free < (size * 3 + (2 << 30)):
                raise ValueError("insufficient disk for the next memory case")
            child = work / case_name(direction, size)
            child.mkdir(mode=0o700)
            children.append(child)
            for name in manifest["artifacts"]:
                shutil.copy2(work / name, child / name)
            prepared = copy.deepcopy(manifest)
            prepared["memory_matrix"] = False
            prepared["memory_case"] = {"direction": direction, "fixture_bytes": size, "warmup_bytes": WARMUP, "chunk_bytes": CHUNK}
            prepared["fixture_bytes"] = size
            prepared["cases"] = ["memory-controls", f"memory-{direction}-warmup", f"memory-{direction}-measured"]
            prepared["case_sizes"] = {prepared["cases"][1]: WARMUP, prepared["cases"][2]: size}
            (child / "build-manifest.json").write_text(json.dumps(prepared, indent=2) + "\n")
            with (child / "coordinator.log").open("x") as output:
                active = subprocess.Popen([str(child / "run.sh"), "--run-prepared", str(child)], cwd=child, stdout=output, stderr=subprocess.STDOUT)
                code = active.wait(timeout=420)
                active = None
            print(f"{child.name}: coordinator exit {code}", flush=True)
            if code != 0:
                break
        return compare(work)
    finally:
        if active is not None and active.poll() is None:
            active.terminate()
            try:
                active.wait(timeout=5)
            except subprocess.TimeoutExpired:
                active.kill()
                active.wait(timeout=5)
        for child in children:
            subprocess.run(["python3", str(child / "cli_pty.py"), "--workdir", str(child), "--cleanup"], timeout=10, check=True)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        # Interrupted or incomplete attempts still receive a machine-readable
        # report. Missing issued criteria never become a passing comparison.
        compare(work)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    work = args.work.resolve()
    passed = run_matrix(work) if args.run else compare(work)
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
