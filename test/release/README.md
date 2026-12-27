# Agent collection in the server release

Run from the Merlin repository with Go, GNU Make, GNU timeout, Python 3.11+ and
PyYAML installed:

```sh
timeout -k 10 280 python3 test/release/check_agent_build.py --agent ../merlin-agent --agent-ref dev
```

The check creates a detached Agent worktree under Merlin's ignored, disk-backed
`data/temp` directory. It runs the actual `build_agents` shell from `release.yml`,
then the Agent copy command from `move_agents`. All seven existing binaries must
arrive unchanged in `data/bin`, with the expected platforms and Makefile-selected
version and commit in their Go build metadata. The worktree and binaries are
removed afterwards. No Agent process is started and no release is published.

Use `--agent-ref` to select a fixed Agent commit and `--workflow` to check an older
workflow file. With the old workflow, `--expect-missing-directory` requires the
specific `bin/vdev/<commit>` collection failure after all seven real builds have
succeeded; unrelated build failures do not count as a reproduced regression.

The check limits Go build parallelism by default. It uses the existing Go cache;
in a restricted sandbox, set `GOCACHE` to a writable disk-backed cache. The build
step has a 240-second timeout. The DLL, CLI, server archives and GitHub upload
steps are outside this focused check.
