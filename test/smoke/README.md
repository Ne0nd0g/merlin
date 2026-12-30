# Merlin end-to-end smoke test

A black-box regression gate for the whole agent↔server round-trip. Because Merlin has few unit
tests, this is the primary "did a dependency bump break anything?" check.

## Run

```bash
./test/smoke/run.sh
```

Assumes the `merlin-agent` repo is a sibling of this one (`../merlin-agent`). Override paths/addr
with env vars: `MERLIN`, `AGENT`, `ADDR`, `TIMEOUT`. The coordinator uses the binaries' built-in loopback test defaults; do not pass production credentials.

## What it does

`run.sh` builds the server + agent from the local workspace, starts the server headless, then runs
the gRPC driver (`driver/`, part of the `merlin` module — no separate go.mod). For each transport
it creates a listener, launches the agent against it, waits for the agent to register, and runs a
`pwd` job, asserting the job reaches status `Complete`:

| Transport | Listener `Protocol` | Agent `-proto` | Scheme |
|-----------|---------------------|----------------|--------|
| HTTP      | `HTTP`              | `http`         | http   |
| H2C       | `H2C`               | `h2c`          | http   |
| HTTPS     | `HTTPS`             | `https`        | https  |
| HTTP2     | `HTTP2`             | `h2`           | https  |
| HTTP3     | `HTTP3`             | `http3`        | https  |

TLS transports use a self-signed cert the driver generates; the agent dials with `-secure=false`.
On the clear-text HTTP transport, agents register and complete jobs on both `/one` and `/two`.
The driver then changes the running listener's `URLS` to `/two,/three` over gRPC and verifies an
agent on `/three` completes a job without a restart. It also checks that a rejected URL list
leaves the reported option unchanged. This transport also runs small typed upload/download controls and independently hashes both destinations. Exit 0 means these smoke cases passed; it does not prove the full file-transfer acceptance plan.

## Bounded file-transfer smoke

Build the interactive CLI from the matching development workspace, then prepare:

```bash
AGENT=/path/to/agent/worktree ./test/smoke/run.sh --file-transfers \
  --cli /path/to/built/merlin-cli --evidence-dir /disk/new-smoke-directory --prepare-only
```

Preparation starts no server, Agent, CLI or listener. It records source pins and
source-tree digests, binary/module metadata, SHA-256 hashes, and a fixed case list.
The prepared directory contains its own frozen helpers. After live authorization:

```bash
timeout -k 10 1800 /disk/new-smoke-directory/run.sh --run-prepared /disk/new-smoke-directory
```

Each prepared directory is one attempt. The runner verifies artifact hashes,
refuses occupied loopback ports and less than 2 GiB of free disk, and retains all
evidence on disk. It owns TCP ports 50661 (RPC), 18080, 18082, 18443 and 18444,
and UDP 18445; `ADDR` can change the RPC address during preparation. Cleanup checks
an exact PID, executable and process-start tick. It never uses process-name kills.
Agent files, CLI snapshots and temporary files stay inside the owned directory.

The mode drives the actual CLI through a PTY: upload, download, detail and list.
It transfers binary 8 MiB fixtures in both directions on all five HTTP transports,
using default 512 KiB, 64 KiB and 1 MiB chunks with explicit test timing of zero
sleep/skew. The driver checks effective geometry and confirmed progress, and the
report independently reopens and hashes the expected destination paths. A valid
issued request that fails is `FAIL`; an unissued or unreachable case is `NOT RUN`.
`case-report.json` always leaves full-plan acceptance pending. Separate
prepared modes exercise memory comparison, pacing and loss, cancellation,
filesystem errors, FIFO sources, admission, restarts, mixed versions, peer
routes and generated-file ownership. Windows filesystem and SMB peer behavior
requires a real Windows environment and is not established by these Linux modes.

For the checker's baseline dry run, prepare the same new CLI and driver against
isolated binaries from the plan's pinned old server and Agent:

```bash
./test/smoke/run.sh --file-transfers --baseline --cli /path/to/new/merlin-cli \
  --server-binary /disk/pinned-baseline/merlinServer \
  --agent-binary /disk/pinned-baseline/merlinAgent \
  --evidence-dir /disk/new-baseline-attempt --prepare-only
```

`baseline-build.json` alongside the old server must contain its source pins and
binary hashes. The baseline first checks authentication, ordinary jobs and actual
small-file bytes, then issues valid 8 MiB commands through the new CLI. Missing
capability is the expected large-transfer `FAIL`, with a nonzero exit and
`baseline_expected_red: true` only after those controls pass. Merely preparing
this baseline is not an observed red result.

Offline harness checks (no product processes):

```bash
PYTHONDONTWRITEBYTECODE=1 timeout -k 10 30 python3 -m unittest discover -s test/smoke -p '*_test.py'
bash -n test/smoke/run.sh
```

## Paired memory acceptance

Prepare the plan's separate memory comparison without starting product processes:

```bash
AGENT=/path/to/agent/worktree ./test/smoke/run.sh --file-transfer-memory \
  --cli /path/to/built/merlin-cli --evidence-dir /disk/new-memory-directory --prepare-only
```

This builds server and Agent with the explicit `merlin_transfer_acceptance` tag.
The tag records only numeric peaks for each sender/receiver raw chunk, encoded
input frame and per-hop encoded reservation. Ordinary builds compile those hooks
away and write no measurement files. The tagged instrumentation does not replace
transfer I/O, encoding, authentication or scheduling. Raw peaks describe the
transfer engine's chunk storage; kernel process high-water values include the
CLI, gRPC and all other allocations as well.

After authorization, run the frozen directory's usual `--run-prepared` command
with `timeout -k 10 1800`. Four cases run sequentially on HTTP: upload and download,
each at 16 MiB and 1 GiB. Each uses fresh server/Agent/CLI processes, one active
transfer, 512 KiB chunks, explicit zero sleep/skew and the same 8 MiB warm-up.
The per-case driver deadline is 360 seconds; the coordinator has a 420-second
cleanup bound. Only loopback TCP 50661 and 18080 are required. Each case rechecks
ports and disk, and records exact process identities before any cleanup.

The existing PTY controller samples all three processes every 10 ms from before
the warm-up through the measured delivery and captures kernel `VmHWM` while all
three remain alive. Raw samples retain the actual maximum sampling gap. The
report also retains observed disk spool peaks, numeric chunk/envelope peaks,
transfer elapsed times and independent destination hash checks. Files and
samples stay on disk; memory use of the sampler is bounded.

`memory-report.json` uses each process's maximum observed RSS or `VmHWM`, including
its required final snapshot. Linux `/proc` values are approximate and a later
`VmHWM` can be lower than an earlier reading; all earlier peaks are retained.
The frozen manifest records this aggregation method. The report compares
these peaks for 1 GiB and 16 MiB for each process in each
direction. Every increase must be at most 64 MiB. Missing measurements, changed
binaries/conditions, reused processes, incomplete delivery or over-budget
observations cannot pass. Unissued cases remain `NOT RUN`; missing valid evidence
after both requests were issued is `FAIL`. The report leaves full-plan acceptance
pending; this mode does not cover the separate pacing, cancellation, fault,
compatibility or platform cases. All run directories are single-attempt evidence.

## Peer and generated-file preservation checks

Prepare `--file-transfer-peer` with the matching built CLI, an unused disk-backed
`--evidence-dir`, and `--prepare-only`; run that directory with `--run-prepared`.
The checker binds TCP 19001 and 19003 and UDP 19002 in addition to the ordinary
HTTP and RPC ports. A negative-wait child uses each real peer transport; the
nested TCP child reaches the server through two Agents. Each route uploads and
downloads an owned 4 MiB binary fixture through the real CLI. The checker hashes
both final destinations, reads tagged numeric per-hop envelope peaks, and checks
that negative-wait children did not use periodic sleeps. The diagnostic
`--file-transfer-peer-udp-download` and `--file-transfer-peer-udp-pair` modes
cover narrower UDP cases and do not replace the full route matrix.

Prepare `--file-transfer-generated` in the same way to exercise an existing
`RunModule` generated-result job. A tagged Agent fixture supplies only the benign
owned source file in place of a Windows producer. The normal job dispatcher,
transfer adoption, delivery, source cleanup and destination hash check remain
real. Ordinary builds cannot activate this fixture. This check does not prove
Windows process collection, ACL behavior or SMB delivery.

## Notes for maintainers

The configuration restart regression is `test/smoke/config/run.sh`. It builds the local server,
creates all five HTTP transports and a TCP peer listener over TLS gRPC, stops the process, then
checks their IDs, options, and running states after a second process starts with the same `-config`
file. The HTTP3 listener remains stopped. Set `MODE=baseline`
to run without `-config`; the final check should fail because listeners are in memory only.
The second launch overrides the saved gRPC address and checks that the next successful listener
save records the effective address. The check also runs agent jobs on every restored HTTP-family
transport and both restored HTTP routes,
tests each listener mutation's file update, and verifies failed start and save operations preserve
the previous file.

- The gRPC server always serves TLS (self-signed); clients dial TLS with `InsecureSkipVerify` when
  not in secure mode. Auth is an `authorization: <password>` metadata header on every call.
- Job status strings: `Created` → `Sent` → `Returned` → `Complete`.
- `GetAgentJobs` is currently unimplemented on the server; the driver uses `GetAllJobs` + filter.


## Scheduler and loss acceptance

Prepare with `--file-transfer-behavior --cli BUILT_CLI --evidence-dir NEW_DIR --prepare-only`, then run the frozen directory with `--run-prepared NEW_DIR`. It uses loopback TCP 50661 (RPC), 18080 (listener) and 18081 (owned opaque fault proxy), with fresh availability checks. Ordinary builds contain no observation recorder or test barriers.

The explicit `merlin_transfer_acceptance` build observes actual selected sleep intervals, check-ins, receiver writes and commits. The seven-case manifest has one authenticated ordinary-job control, 4 MiB uploads/downloads at sleep 1s/skew 250ms with real CLI nonterminal status queries, and four deliberate one-message loss cases (upload acknowledgement request, download acknowledgement response, and each direction's terminal exchange). Destination writes must remain contiguous and occur once; each destination commits once and independently hashes correctly. Ordinary jobs must still return after a drop. The observer receives only event names, timestamps and numeric phase/offset/length values; the proxy never decodes encrypted traffic or saves bodies/credentials. Event count and I/O barrier duration are bounded. Missing requested drops or invalid observed pacing fail issued tests.

Memory-only builds leave the separate event recorder disabled. The public `merlin-message/acceptance` package supplies no-op ordinary-build hooks so the Agent scheduler and server/shared I/O boundaries use the same explicitly tagged observation format. Tests control timing at staging and replacement only through an owned control directory; no control is enabled in regular builds.


`--file-transfer-cancel` prepares a separate nine-case manifest (one ordinary control plus eight cancellations). It uses the same owned ports and pacing, fixed 4 MiB stimuli and 32-byte pre-existing sentinels with mode 0640. Actual write/commit boundaries are held at most 30 seconds. Cancel is sent through the real CLI; numeric commit-gate observations establish each ordering before releasing a held worker. Cancellation must preserve bytes and permissions and remove all owned partials; replacement-first must retain the independently hashed complete file and remain complete under a repeated cancel. Queued cancellation also verifies no staging grant/bytes and releases its owned active blocker. Independent artifact checks compare each preserved sentinel or completed source against its actual final destination.
