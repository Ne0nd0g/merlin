#!/usr/bin/env python3
"""Exercise the release workflow's Agent build and collection with real binaries."""

import argparse
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

import yaml


ARTIFACTS = {
    "merlinAgent-Windows-x64.exe": ("windows", "amd64"),
    "merlinAgent-Windows-x64-Debug.exe": ("windows", "amd64"),
    "merlinAgent-Linux-x64": ("linux", "amd64"),
    "merlinAgent-Darwin-x64": ("darwin", "amd64"),
    "merlinAgent-Darwin-arm64": ("darwin", "arm64"),
    "merlinAgent-Linux-arm": ("linux", "arm"),
    "merlinAgent-Linux-arm64": ("linux", "arm64"),
}


def output(argv, cwd):
    """Read a bounded local tool's output without invoking a shell."""
    return subprocess.check_output(argv, cwd=cwd, text=True, timeout=30).strip()


def check_metadata(path, platform, version, commit, cwd):
    """Check the actual binary's platform and linker-injected identity."""
    settings = {}
    for line in output(["go", "version", "-m", str(path)], cwd).splitlines():
        if line.startswith("\tbuild\t"):
            key, value = shlex.split(line)[1].split("=", 1)
            settings[key] = value
    assert (settings["GOOS"], settings["GOARCH"]) == platform, path
    flags = shlex.split(settings["-ldflags"])
    prefix = "github.com/Ne0nd0g/merlin-agent/v2/core."
    assert f"{prefix}Version={version}" in flags, path
    assert f"{prefix}Build={commit}" in flags, path


def digest(path):
    """Compare collected artifacts without loading a binary into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", type=Path, required=True, help="local Agent repository")
    parser.add_argument("--agent-ref", default="dev", help="Agent commit to build (default: dev)")
    parser.add_argument("--workflow", type=Path, help="release.yml to exercise")
    parser.add_argument("--expect-missing-directory", action="store_true",
                        help="require the old workflow's specific collection failure")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    workflow = args.workflow or root / ".github/workflows/release.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["release"]["steps"]
    build = next(step["run"] for step in steps if step.get("id") == "build_agents")
    move = next(step["run"] for step in steps if step.get("id") == "move_agents")
    copies = [line for line in move.splitlines()
              if line.strip().startswith("cp ") and "/merlin-agent/merlinAgent-" in line]
    assert len(copies) == 1, "expected one Agent collection command in move_agents"
    agent = args.agent.resolve()
    temp_root = root / "data/temp"
    temp_root.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="release-agent-check-", dir=temp_root))
    checkout = scratch / "agent"
    added = False
    try:
        subprocess.run(["git", "worktree", "add", "--detach", str(checkout), args.agent_ref],
                       cwd=agent, check=True, timeout=30)
        added = True
        commit = output(["git", "rev-parse", "HEAD"], checkout)
        version = output(["git", "describe", "--tags", "--always", "--dirty"], checkout)
        version = version.removeprefix("v")
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env.setdefault("GOMAXPROCS", "2")
        env.setdefault("GOFLAGS", "-mod=readonly -p=2")
        log = scratch / "build.log"
        print(f"Agent {commit}, version {version}: running workflow build_agents", flush=True)
        with log.open("w") as stream:
            result = subprocess.run(
                ["timeout", "-k", "10", "240", "bash", "--noprofile", "--norc",
                 "-e", "-o", "pipefail", "-c", build],
                cwd=checkout, env=env, stdout=stream, stderr=subprocess.STDOUT,
                timeout=255,
            )
        if args.expect_missing_directory:
            old_path = f"bin/vdev/{commit}/merlinAgent-*"
            text = log.read_text()
            assert result.returncode != 0 and "mv: cannot stat" in text and old_path in text, text[-6000:]
            artifacts = checkout / f"bin/v{version}/{commit}"
        else:
            assert result.returncode == 0, log.read_text()[-6000:]
            artifacts = checkout
        found = {path.name for path in artifacts.glob("merlinAgent-*") if path.is_file()}
        assert found == set(ARTIFACTS), f"unexpected artifact set: {sorted(found)}"
        for name, platform in ARTIFACTS.items():
            check_metadata(artifacts / name, platform, version, commit, checkout)
        if args.expect_missing_directory:
            assert not list(checkout.glob("merlinAgent-*")), "unexpected root artifacts"
            print("REPRODUCED: all 7 binaries built with correct metadata; collection used the missing vdev directory")
            return
        bundle = scratch / "bundle"
        bundle.mkdir()
        # Relocate only the hosted runner's Agent path; execute the workflow's real cp command.
        copy = copies[0].replace("/home/runner/work/merlin-agent", shlex.quote(str(checkout)))
        subprocess.run(["bash", "-e", "-o", "pipefail", "-c", "mkdir -p data/bin\n" + copy],
                       cwd=bundle, check=True, timeout=30)
        collected = bundle / "data/bin"
        assert {path.name for path in collected.iterdir()} == set(ARTIFACTS)
        for name in ARTIFACTS:
            assert digest(artifacts / name) == digest(collected / name), name
        print("PASS: all 7 Agent artifacts collected unchanged; platform, version and build metadata match")
    finally:
        if added:
            subprocess.run(["git", "worktree", "remove", "--force", str(checkout)],
                           cwd=agent, check=True, timeout=30)
        shutil.rmtree(scratch)


if __name__ == "__main__":
    main()
