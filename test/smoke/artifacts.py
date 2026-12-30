#!/usr/bin/env python3
"""Freeze and verify only the binaries, helpers and case inputs for this smoke run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

NAMES = ("merlinServer", "merlinAgent", "driver", "merlin-cli", "run.sh", "cli_pty.py", "artifacts.py", "baseline-build.json", "memory.py")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source(directory):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(directory), *args])
    tree = hashlib.sha256()
    for name in sorted(set(git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\0"))):
        if not name:
            continue
        path = directory / os.fsdecode(name)
        if path.is_file():
            tree.update(name + b"\0" + bytes.fromhex(digest(path)))
    return {"head": git("rev-parse", "HEAD").decode().strip(),
            "source_sha256": tree.hexdigest(), "dirty": bool(git("status", "--porcelain"))}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--report", action="store_true")
    p.add_argument("--rpc", default="127.0.0.1:50661")
    p.add_argument("--file-transfers", action="store_true")
    p.add_argument("--baseline", action="store_true")
    p.add_argument("--memory-matrix", action="store_true")
    p.add_argument("--behavior", action="store_true")
    p.add_argument("--cancellation", action="store_true")
    p.add_argument("--filesystem", action="store_true")
    p.add_argument("--fifo", action="store_true")
    p.add_argument("--saturation", action="store_true")
    p.add_argument("--restart", action="store_true")
    p.add_argument("--server-restart", action="store_true")
    p.add_argument("--legacy-cli", action="store_true")
    p.add_argument("--compat-agent-mode", type=int, choices=(1, 2), default=0)
    p.add_argument("--generated", action="store_true")
    p.add_argument("--peer", action="store_true")
    p.add_argument("--peer-case", choices=("all", "reverse", "udp-pair", "udp-download"), default="all")
    p.add_argument("--timeout", default="180s")
    p.add_argument("--source", action="append", type=Path, default=[])
    args = p.parse_args()
    work = args.work.resolve()
    manifest = work / "build-manifest.json"
    if args.report:
        data = json.loads(manifest.read_text())
        if data.get("memory_matrix"):
            from memory import compare
            raise SystemExit(0 if compare(work) else 1)
        observed = {}
        log = work / "transfer-cases.jsonl"
        if log.exists():
            for line in log.read_text().splitlines():
                row = json.loads(line)
                if row["id"] in observed:
                    raise SystemExit("duplicate case ID in evidence")
                observed[row["id"]] = row
        rows = []
        for case in data["cases"]:
            row = observed.get(case, {"id":case,"issued":False,"outcome":"NOT RUN","error":"case was not reached"})
            if row["outcome"] == "PASS" and not row.get("issued"):
                row["outcome"], row["error"] = "FAIL", "passing case was not issued"
            if row["outcome"] == "PASS" and not case.endswith("controls") and not case.startswith("saturation-") and not case.startswith("compat-"):
                try:
                    source_path = Path(row["source"]).absolute()
                    destination = Path(row["destination"]).resolve(strict=True)
                    if not source_path.is_relative_to(work) or not destination.is_relative_to(work):
                        raise ValueError("fixture escaped the owned evidence directory")
                    expected_size = data.get("case_sizes", {}).get(case, data["fixture_bytes"])
                    if destination.stat().st_size != expected_size:
                        raise ValueError("independent size check failed")
                    if case == "generated-file":
                        if source_path.exists() or source_path.is_symlink():
                            raise ValueError("generated source was not removed")
                    else:
                        source_path = source_path.resolve(strict=True)
                        if source_path.stat().st_size != expected_size or digest(source_path) != row["sha256"]:
                            raise ValueError("independent source check failed")
                    if digest(destination) != row["sha256"]:
                        raise ValueError("independent destination check failed")
                    row["independent_destination_check"] = "PASS"
                except (OSError, KeyError, ValueError) as error:
                    row["outcome"], row["error"] = "FAIL", str(error)
            rows.append(row)
        red = data["baseline"] and len(rows) == 3 and rows[0]["outcome"] == "PASS" and all(r["issued"] and r["outcome"] == "FAIL" and r.get("error") == "expected baseline failure: capability is unsupported" for r in rows[1:])
        report = {"scope":data["scope"],"smoke_pass":bool(rows) and all(r["outcome"] == "PASS" for r in rows),
                  "baseline_expected_red":red,"cases":rows,"full_plan_acceptance":"PENDING"}
        (work / "case-report.json").write_text(json.dumps(report,indent=2)+"\n")
        if data["file_transfers"] and not report["smoke_pass"]:
            raise SystemExit(1)
        return
    if args.verify:
        data = json.loads(manifest.read_text())
        for name, record in data["artifacts"].items():
            if digest(work / name) != record["sha256"]:
                raise SystemExit("prepared artifact changed: " + name)
        return
    artifacts = {}
    for name in NAMES:
        path = work / name
        if path.exists():
            record = {"sha256": digest(path)}
            if name in NAMES[:4]:
                record["build"] = subprocess.check_output(["go", "version", "-m", str(path)], text=True)
            artifacts[name] = record
    directories = set(path.resolve() for path in args.source)
    gowork = os.environ.get("GOWORK", "off")
    if gowork != "off":
        workspace = json.loads(subprocess.check_output(["go", "work", "edit", "-json", gowork]))
        for entry in workspace.get("Use", []):
            directories.add((Path(gowork).parent / entry["DiskPath"]).resolve())
    cases = []
    if args.file_transfers:
        if args.baseline:
            cases = ["baseline-controls", "baseline-upload-8MiB", "baseline-download-8MiB"]
        else:
            cases = []
            for protocol in ("http","h2c","https","http2","http3"):
                cases.append(protocol + "-controls")
                cases.extend(f"{protocol}-{direction}-{chunk}" for direction in ("upload","download") for chunk in (0,65536,1048576))
    if args.memory_matrix or args.behavior or args.peer or args.generated:
        for name in ("merlinServer", "merlinAgent"):
            if "merlin_transfer_acceptance" not in artifacts[name]["build"]:
                raise SystemExit("memory matrix requires the tagged observation build: " + name)
        cases = []
    data = {"artifacts": artifacts, "sources": {str(path): source(path) for path in sorted(directories)},
            "rpc": args.rpc, "file_transfers": args.file_transfers, "baseline": args.baseline,
            "memory_matrix": args.memory_matrix, "behavior": args.behavior, "cancellation": args.cancellation, "filesystem": args.filesystem, "fifo": args.fifo, "saturation": args.saturation, "restart": args.restart, "server_restart": args.server_restart, "legacy_cli": args.legacy_cli, "compat_agent_mode": args.compat_agent_mode, "peer": args.peer, "peer_case": args.peer_case if args.peer else "", "generated": args.generated,
            "timeout": args.timeout, "cases": cases, "fixture_bytes": 8 << 20,
            "sleep": "0s" if args.file_transfers else "1s", "skew_ms": 0,
            "scope": "HTTP-family delivery smoke; other plan acceptance rows remain pending"}
    if args.memory_matrix:
        data["scope"] = "paired 16 MiB/1 GiB upload/download memory acceptance"
        from memory import conditions
        data["memory_conditions"] = conditions()
    if args.behavior:
        data.update(scope="real scheduler, progress and network-loss acceptance", fixture_bytes=4<<20, sleep="1s", skew_ms=250, cases=["behavior-controls", "pacing-upload", "pacing-download", "retry-upload-ack", "retry-download-ack", "retry-upload-finish", "retry-download-finish"])
        data["behavior_conditions"] = {"fixture_bytes":4<<20,"chunk_bytes":524288,"sleep_ns":1000000000,"skew_ms":250,"proxy_port":18081,"barrier_timeout_seconds":30,"drop_count_per_case":1}
    if args.cancellation:
        if not args.behavior: raise SystemExit("cancellation requires behavior mode")
        data["scope"]="real staging, queued, receiver-write and replacement cancellation acceptance"
        data["cases"]=["behavior-controls","cancel-upload-staging","cancel-upload-queued"]+[f"cancel-{direction}-{phase}" for phase in ("write","before","after") for direction in ("upload","download")]
        data["case_sizes"]={name:(4<<20 if name.endswith("-after") else 32) for name in data["cases"] if name!="behavior-controls"}
    if args.filesystem:
        if not args.behavior: raise SystemExit("filesystem requires behavior mode")
        data["scope"]="real destination hard-link, directory-create and final-replacement failure acceptance"
        data["cases"]=["behavior-controls"]+[f"filesystem-{direction}-{kind}" for kind in ("hardlink","permission","replace") for direction in ("upload","download")]
        data["case_sizes"]={name:32 for name in data["cases"] if name!="behavior-controls"}
    if args.fifo:
        if not args.behavior: raise SystemExit("FIFO requires behavior mode")
        data["scope"]="real CLI read-to-EOF FIFO capture and cancellation acceptance"
        data["cases"]=["behavior-controls"]+[f"fifo-{direction}-{phase}" for phase in ("complete","cancel") for direction in ("upload","download")]
        data["case_sizes"]={name:(32 if name.endswith("-cancel") else 4<<20) for name in data["cases"] if name!="behavior-controls"}
    if args.saturation:
        if not args.behavior: raise SystemExit("saturation requires behavior mode")
        data["scope"]="real Agent global admission and queue release acceptance"
        data["cases"]=["behavior-controls","saturation-slots"]
        data["admission_conditions"]={"active":8,"queued":32,"excess_rejected":1,"selected_cli_queued":1,"chunk_bytes":524288}
    if args.restart:
        if not args.behavior: raise SystemExit("restart requires behavior mode")
        data["scope"]="owned Agent restart exclusion and fresh transfer acceptance"
        data["cases"]=["behavior-controls","restart-agent"]
        data["case_sizes"]={"restart-agent":4<<20}
        data["restart_conditions"]={"old_boundary":"commit-before","old_destination_bytes":32,"new_source_bytes":4<<20,"old_partial_preserved":True}
    if args.server_restart:
        if not args.behavior: raise SystemExit("server restart requires behavior mode")
        data["scope"]="owned server restart exclusion and fresh transfer acceptance"
        data["cases"]=["behavior-controls","restart-server"]
        data["case_sizes"]={"restart-server":4<<20}
        data["server_restart_conditions"]={"old_boundary":"stage-write","old_destination_bytes":32,"new_source_bytes":4<<20,"old_spool_preserved":True}
    if args.legacy_cli:
        if not args.behavior: raise SystemExit("legacy CLI requires behavior mode")
        data["scope"]="pinned old CLI to new server authenticated legacy rejection"
        data["cases"]=["behavior-controls","compat-old-cli-controls","compat-old-cli-upload-small","compat-old-cli-upload-large","compat-old-cli-download"]
        data["compat_conditions"]={"small_upload_bytes":1024,"large_upload_bytes":8<<20,"header_rejection":"upgrade required","original_preserved":True}
    if args.generated:
        data.update(scope="real generated-file result ownership on an owned benign fixture", fixture_bytes=4<<20, cases=["generated-controls", "generated-file"])
        data["generated_conditions"] = {"producer":"tagged owned-file fixture", "result_boundary":"RunModule/minidump", "source_removed_after_completion":True}
    if args.peer:
        data["scope"] = ("real negative-wait TCP/UDP and nested peer transfer acceptance" if args.peer_case == "all" else
                         "real negative-wait reverse TCP/UDP peer transfer acceptance" if args.peer_case == "reverse" else
                         "isolated UDP negative-wait diagnostic")
        routes = ("udp", "tcp", "nested") if args.peer_case == "all" else (("udp-reverse", "tcp-reverse") if args.peer_case == "reverse" else ("udp",))
        directions = ("download",) if args.peer_case == "udp-download" else ("upload", "download")
        data["cases"] = ["peer-controls"] + [f"peer-{route}-{direction}" for route in routes for direction in directions]
        data["fixture_bytes"] = 4 << 20
        data["peer_conditions"] = {"tcp_ports": [19001, 19003], "udp_port": 19002, "child_sleep": "-1s", "message_limit_bytes": 4 << 20, "retained_limit_bytes": 8 << 20}
    if args.compat_agent_mode:
        data["scope"] = "pinned mixed-version Agent compatibility and legacy rejection"
        data["cases"] = (["compat-agent-controls", "compat-old-agent-upload-small", "compat-old-agent-upload-large", "compat-old-agent-download"] if args.compat_agent_mode == 1 else ["compat-agent-controls", "compat-old-server-agent-upload", "compat-old-server-agent-download"])
        data["compat_conditions"] = {"old_agent": args.compat_agent_mode == 1, "old_server": args.compat_agent_mode == 2, "original_preserved": True}
        provenance = json.loads((work / "baseline-build.json").read_text())
        name = "merlinAgent" if args.compat_agent_mode == 1 else "merlinServer"
        if artifacts[name]["sha256"] != provenance["binaries"][name]["sha256"]:
            raise SystemExit("compatibility binary differs from pinned build: " + name)
        data["baseline_provenance"] = provenance
    if args.baseline:
        provenance = json.loads((work / "baseline-build.json").read_text())
        for name in ("merlinServer", "merlinAgent"):
            if artifacts[name]["sha256"] != provenance["binaries"][name]["sha256"]:
                raise SystemExit("baseline binary differs from its pinned build: " + name)
        data["baseline_provenance"] = provenance
    manifest.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
