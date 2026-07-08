# ShadowAI Watch

**Passive OS-level discovery and auditing for AI coding agents on Linux.**

`shadowai-watch` watches your machine and records what AI agents actually do — every LLM API call, every child process they spawn, every file they touch, every outbound connection. It does this from the outside, without hooking, patching, or cooperating with the agent.

Built for security teams, platform engineers, and researchers who need ground-truth visibility into what autonomous coding agents are doing on managed hosts.

## Get started

Requires **Linux** and **Python 3.10+**.

```bash
git clone https://github.com/ThalesGroup/shadowai-watch.git
cd shadowai-watch
pip install .
```

Run the default watcher — colored terminal output, audit log at `~/.shadowai_watch/audit.jsonl`:

```bash
shadowai-watch watch
```

You'll see discovery events as AI agents come online, and the audit log will grow with follow-up events for as long as each agent runs.

### Monitoring modes

Choose how much the watcher sees with `--mode` (default `auto` picks the best available for your privileges):

| Mode | Requires | Captures |
|---|---|---|
| `polling` | nothing | Active processes, files under the agent's working tree, established connections. |
| `sni` | `CAP_NET_RAW` | Adds outbound connection details from TLS traffic. |
| `ebpf` | root, and `libbpf` | Everything, in full: every subprocess, every file read/write anywhere, every connection — including short-lived ones polling would miss. |

For the deepest visibility, run with eBPF:

```bash
sudo -E shadowai-watch watch --mode ebpf
```

eBPF needs **libbpf ≥ 1.0** (and root). It's preinstalled on Ubuntu 24.04+, Debian 12+, Fedora, and Amazon Linux 2023. If eBPF isn't available, the watcher automatically falls back to polling and prints the exact reason. To install libbpf:

```bash
sudo apt-get install libbpf1     # Debian/Ubuntu (24.04+/12+)
sudo dnf install libbpf          # Fedora/RHEL
```

Already installed? Check with `ldconfig -p | grep libbpf` — you want `libbpf.so.1`.

> **Ubuntu 22.04 note:** its stock `libbpf0` (0.5.0) is **too old** — it can't read a modern kernel's BTF, so eBPF won't load. Install `libbpf1` from `jammy-backports`, run on 24.04+, or point `SHADOWAI_WATCH_LIBBPF` at a `libbpf.so.1` ≥ 1.0. Until then, polling mode works with no extra setup.

### Why

Coding agents run arbitrary commands, write files, and reach out to third-party APIs on behalf of users. Most tooling around them is instrumentation added by the agent itself — helpful, but trivially bypassable and dependent on the agent choosing to report honestly. `shadowai-watch` sits outside the agent and observes it from the host, giving you an independent view of its behavior that the agent cannot suppress or tamper with.

The result is an append-only, structured JSONL audit log with strong process-identity guarantees (PID + `start_time` disambiguates across PID reuse).

### Features

- **Zero-instrumentation agent discovery.** Detects any process on the host that begins talking to a known LLM endpoint. No SDK integration, no wrappers, no agent cooperation required.
- **Full-subtree monitoring.** Once an agent is discovered, its entire process tree is tracked: child commands, file writes, network connections, exits.
- **Vendor catalog** with sensible defaults for remote providers (OpenAI, Anthropic, Google, Mistral, Cohere, DeepSeek, xAI, AWS Bedrock, Azure OpenAI) *and* locally-hosted runtimes (Ollama on `:11434`, LM Studio on `:1234`, `llama.cpp` server on `:8080`, vLLM on `:8000`, text-generation-webui on `:5000`/`:7860`). CLI tooling to add/remove vendors or ignore false positives.
- **Structured JSONL audit log** with a stable, documented [wire format](docs/DASHBOARD_PROTOCOL.md) — machine-parseable, one envelope per line, monotonic sequence numbers, deterministic per-agent session UUIDs.
- **Optional export pipeline** to a remote dashboard/SIEM over HTTPS with API-key auth, TLS verification, exponential backoff, and on-disk spooling that survives restarts.
- **Replay tool** to backfill an existing audit log into a dashboard endpoint.
- **Colored terminal sink** for live tailing during interactive use.

### Commands

#### `watch`
Start discovery and monitoring. Events append to the audit log; optional sinks (terminal, remote HTTP, local file) run in parallel.

```
shadowai-watch watch [--interval 0.2] [--dns-interval 60]
                     [--watch-depth 3]
                     [--dashboard-host HOST:PORT | --dashboard-url URL]
                     [--dashboard-api-key KEY]
                     [--export-file PATH]
                     [--no-terminal]
```

#### `scan`
One-shot: list every currently active LLM-connected process. Useful for `cron` sweeps and ad-hoc checks.

```
shadowai-watch scan --format table|json
```

#### `log`
Query the local audit log with filters.

```
shadowai-watch log [--agent-pid PID] [--event-type TYPE ...] [--follow] [--format json|table]
```

#### `domains`
List all LLM provider domains being tracked.

```
shadowai-watch domains
```

#### `vendors` / `ignore`
Manage the known-vendor and ignored-vendor catalogs (stored under `~/.shadowai_watch/`).

```
shadowai-watch vendors list
shadowai-watch vendors add anthropic api.anthropic.com
shadowai-watch vendors remove anthropic
shadowai-watch ignore add "*.internal.example.com"
shadowai-watch import-vendors vendors.json
shadowai-watch export-vendors --out vendors.json
```

#### `export-status` / `export-replay`
Inspect the export spool and replay a historical audit log to a dashboard.

```
shadowai-watch export-status
shadowai-watch export-replay --url https://dashboard.example.com/ingest --api-key ...
```

Run `shadowai-watch --help` for the full option surface.

### Event model

Every event is a self-contained JSON envelope. Five event types:

| Type | Fired when |
|---|---|
| `agent_discovered` | First time a process is seen talking to a known LLM endpoint |
| `command_executed` | A child process spawns under a tracked agent |
| `file_modified`    | A file changes under the agent's working tree |
| `network_connection` | An outbound TCP connection is observed from the agent or a child |
| `agent_exited`     | Agent root and its subtree have all exited (after a grace period) |

Every envelope carries `host_id`, `boot_id`, `session_id`, `agent_session_id`, and a per-session monotonic `seq`. See [`docs/DASHBOARD_PROTOCOL.md`](docs/DASHBOARD_PROTOCOL.md) for the full wire specification.

Example (from `~/.shadowai_watch/audit.jsonl`):

```json
{
  "schema_version": "1.0",
  "seq": 0,
  "host": {"host_id": "8f1c...", "boot_id": "2a3b...", "hostname": "worker-01", "agent_scope_version": "0.2.0"},
  "session_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "agent_session_id": "550e8400-e29b-41d4-a716-446655440000",
  "event": {
    "timestamp": "2026-06-30T10:42:00.000+00:00",
    "event_type": "agent_discovered",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "agent_cmdline": ["python", "-m", "myagent"],
    "agent_exe": "/usr/bin/python3.12",
    "agent_cwd": "/home/alice/project",
    "agent_uid": 1000,
    "llm_provider": "openai",
    "llm_domain": "api.openai.com"
  }
}
```

### Exporting to a dashboard

Point `shadowai-watch` at a dashboard server by `host:port` — the CLI builds `http://HOST:PORT/api/ingest/events/batch` for you:

```bash
sudo -E shadowai-watch watch --dashboard-host <HOST>:<PORT>
```

That's it — events start streaming to the dashboard in batches, and the same envelopes still append to `~/.shadowai_watch/audit.jsonl`.

For custom scheme or path (HTTPS, non-default route, bearer auth), use the full URL form:

```bash
export SHADOWAI_WATCH_EXPORT_API_KEY=sk-...
shadowai-watch watch \
  --dashboard-url https://dashboard.example.com/ingest \
  --dashboard-api-key "$SHADOWAI_WATCH_EXPORT_API_KEY"
```

The exporter:

- **Batches** by default 50 events / 2 s (both configurable).
- **Retries** with exponential backoff on any non-2xx or network error.
- **Spools** to disk (`~/.shadowai_watch/export_spool.jsonl` by default) — spooled events survive restarts.
- **Authenticates** with an `Authorization: Bearer <token>` header.
- **Enforces TLS** by default; accepts a custom CA bundle via `--export-ca-bundle`.

The wire is the same JSON envelope written to the local audit log — no transformation. Implement an endpoint that conforms to [`docs/DASHBOARD_PROTOCOL.md`](docs/DASHBOARD_PROTOCOL.md) and any number of agents will stream into it.

### Configuration

State lives under `~/.shadowai_watch/`:

```
~/.shadowai_watch/
├── audit.jsonl           # append-only local audit log
├── export_spool.jsonl    # export retry queue (created on failure)
├── known_vendors.jsonl   # extensible vendor catalog (seeded on first run)
└── ignored_vendors.jsonl # domain patterns to skip
```

Environment variables:

| Name | Purpose |
|---|---|
| `SHADOWAI_WATCH_EXPORT_URL`       | Default dashboard/export endpoint |
| `SHADOWAI_WATCH_EXPORT_API_KEY`   | Bearer token for the endpoint |
| `SHADOWAI_WATCH_EXPORT_CA_BUNDLE` | Custom CA bundle path |

CLI flags always override environment variables.

### Security & privacy

- **Audit log lives on the same machine as the agent.** If the machine is compromised, an attacker with root can rewrite it. For durable evidence, ship events to a remote dashboard.
- **No telemetry.** `shadowai-watch` never phones home. The only network egress is to endpoints you explicitly configure.
- **Payloads are metadata, not content.** File changes are logged by path, not content. Network events are logged by peer/host/port, not by payload. `shadowai-watch` does not intercept, decrypt, or exfiltrate LLM prompts, completions, or agent-side secrets.
- **Least-privilege by default.** Runs unprivileged out of the box; broader host visibility is available for operators who need it.

## Documentation

- [Dashboard wire protocol](docs/DASHBOARD_PROTOCOL.md) — full envelope schema, transport, delivery semantics.
- [eBPF backend design](docs/EBPF_LIMITATION.md) — internals of the kernel-level probes.

## Building from source

For contributors. The build pipeline is driven by `make`:

```bash
make test     # run the unit test suite
make wheel    # build the wheel
make build    # the full pipeline (run before pushing)
make hooks    # install a git hook that runs the pipeline on every push
```

If you change the eBPF programs in `bpf/*.bpf.c`, rebuild and commit the results:

```bash
sudo apt-get install clang llvm libbpf-dev bpftool   # one-time toolchain setup
make bpf
git add shadowai_watch/bpf_obj/
```

`make build` and CI will fail if `bpf/*.bpf.c` was changed without rebuilding.

## Contributing

If you are interested in contributing to the shadowai-watch project, start by reading the [Contributing guide](/CONTRIBUTING.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](/LICENSE) for details.
