# ShadowAI Watch

**Passive OS-level discovery and auditing for AI coding agents on Linux.**

`shadowai-watch` watches your machine and records what AI agents actually do: the LLM endpoints they talk to, the child processes they spawn, the files they touch and the outbound connections they make. It does this from the outside, without hooking, patching, or cooperating with the agent.

Built for security teams, platform engineers, and researchers who need ground-truth visibility into what autonomous coding agents are doing on managed hosts.

## Get started

Requires **Linux** and **Python 3.10+**. (Linux today; macOS next; Windows is being evaluated.)

Install with [pipx](https://pipx.pypa.io/) and run the default watcher, which prints coloured terminal output and writes the audit log to `~/.shadowai_watch/audit.jsonl`:

```bash
pipx install "git+https://github.com/ThalesGroup/shadowai-watch"
shadowai-watch watch
```

You'll see discovery events as AI agents come online, and the audit log will grow with follow-up events for as long as each agent runs.

### Monitoring modes

Choose how much the watcher sees with `--mode` (default `auto` picks the best available for your privileges):

| Mode | Requires | Captures |
|---|---|---|
| `polling` | nothing | Active processes, files under the agent's working tree, established connections. |
| `sni` | `CAP_NET_RAW` | Adds outbound connection details from TLS traffic. |
| `ebpf` | root, and `libbpf` | Kernel-level capture of every exec and fork in the agent's tree, file reads and writes anywhere (reads of system library and runtime files are filtered as noise), and every outbound TCP connect, including short-lived ones polling would miss. A command that exits before its `/proc` entry can be read may still be missed. |

In polling mode, a command that starts and exits between two scans (default every 0.2 s) produces no `command_executed` event, and file changes are seen only under the agent's working tree. For the deepest visibility, run with eBPF (needs root).

When you run as root, install the tool root-owned as well, so the user being watched cannot modify the code that root runs. Use plain `sudo`, not `sudo -E`: on Ubuntu, plain `sudo` sets `HOME=/root`, so the state lands in root-owned `/root/.shadowai_watch/`. Pass only the variables you need with `--preserve-env`:

```bash
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "git+https://github.com/ThalesGroup/shadowai-watch"
sudo shadowai-watch watch --mode ebpf
# with an export key from the environment:
sudo --preserve-env=SHADOWAI_WATCH_EXPORT_URL,SHADOWAI_WATCH_EXPORT_API_KEY shadowai-watch watch --mode ebpf
```

When it runs as root with state that a non-root user can write (for example under `sudo -E`), `watch` prints a warning that lists the affected paths.

eBPF needs **libbpf ≥ 1.0**. A compatible `libbpf.so.1` is **bundled in the package**, so `--mode ebpf` works out of the box on most systems, including ones whose distro libbpf is too old (e.g. Ubuntu 22.04 ships only libbpf 0.5.0). The loader tries, in order: `$SHADOWAI_WATCH_LIBBPF`, the bundled copy, then the system libbpf (any copy older than 1.0 is skipped). If eBPF still can't load, the watcher falls back to polling and prints the exact reason.

Overrides, if you ever need them:

```bash
# use a specific libbpf instead of the bundled/system one:
sudo SHADOWAI_WATCH_LIBBPF=/path/to/libbpf.so.1 shadowai-watch watch --mode ebpf
```

### Why

Coding agents run arbitrary commands, write files, and reach out to third-party APIs on behalf of users. Most tooling around them is instrumentation added by the agent itself — helpful, but trivially bypassable and dependent on the agent choosing to report honestly. `shadowai-watch` sits outside the agent and observes it from the host, giving you an independent view of its behavior.

How much that view can be trusted depends on how you run it:

- **As root (eBPF), it is tamper-evident.** The agent, running as an ordinary user, cannot stop the watcher or quietly blind it. Ignore patterns that would hide most AI vendors are not applied without `--allow-broad-ignore`, suppressed connections are reported, user-writable state is flagged at start-up, and the audit log is opened without following symlinks. Ship events to a remote dashboard for evidence that survives the host.
- **Unprivileged, it is a visibility tool, not a security boundary.** An agent running as the same user can kill the watcher, edit its state or rewrite its log.

The result is an append-only, structured JSONL audit log with strong process-identity guarantees (PID + `start_time` disambiguates across PID reuse).

### Features

- **Zero-instrumentation agent discovery.** Detects any process on the host that begins talking to a known LLM endpoint. No SDK integration, no wrappers, no agent cooperation required.
- **Full-subtree monitoring.** Once an agent is discovered, its entire process tree is tracked: child commands, file writes, network connections, exits.
- **Vendor catalog** with sensible defaults for remote providers (OpenAI, Anthropic, Google, Mistral, Cohere, DeepSeek, xAI, AWS Bedrock, Azure OpenAI) *and* locally-hosted runtimes (Ollama on `:11434`, LM Studio on `:1234`, `llama.cpp` server on `:8080`, vLLM on `:8000`, text-generation-webui on `:5000`/`:7860`). CLI tooling to add/remove vendors or ignore false positives.
- **Structured JSONL audit log** with a stable, documented [wire format](docs/DASHBOARD_PROTOCOL.md) — machine-parseable, one envelope per line, monotonic sequence numbers, deterministic per-agent session UUIDs.
- **Optional export pipeline** to a remote dashboard/SIEM with API-key auth, TLS certificate verification for `https://` endpoints, exponential backoff, and on-disk spooling that survives restarts. (The Thales dashboard shown in talks is internal and not part of this project; any endpoint that implements the [wire protocol](docs/DASHBOARD_PROTOCOL.md) works.)
- **Replay tool** to backfill an existing audit log into a dashboard endpoint.
- **Colored terminal sink** for live tailing during interactive use.

### Commands

#### `watch`
Start discovery and monitoring. Events append to the audit log; optional sinks (terminal, remote HTTP, local file) run in parallel.

```
shadowai-watch watch [--interval 0.2] [--dns-interval 60]
                     [--watch-depth 3]
                     [--dashboard-host HOST:PORT | --dashboard-url URL]
                     [--api-key-file PATH] [--insecure-http]
                     [--export-file PATH]
                     [--allow-broad-ignore]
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
shadowai-watch export-replay --url https://dashboard.example.com/ingest --api-key-file /etc/shadowai-watch/api-key
```

Run `shadowai-watch --help` for the full option surface.

### Event model

Every event is a self-contained JSON envelope. Six event types:

| Type | Fired when |
|---|---|
| `agent_discovered` | First time a process is seen talking to a known LLM endpoint |
| `command_executed` | A child process spawns under a tracked agent |
| `file_modified`    | A file is created, written, renamed or deleted: under the agent's working tree (polling), or anywhere by the agent's tree (eBPF) |
| `file_accessed`    | A file is opened for reading by the agent's tree (eBPF only) |
| `network_connection` | An outbound TCP connection is observed from the agent or a child |
| `agent_exited`     | Agent root and its subtree have all exited (after a grace period) |

Every envelope carries `host_id`, `boot_id`, `session_id`, `agent_session_id`, and a per-session monotonic `seq`. See [`docs/DASHBOARD_PROTOCOL.md`](docs/DASHBOARD_PROTOCOL.md) for the full wire specification.

Example (from `~/.shadowai_watch/audit.jsonl`):

```json
{
  "schema_version": "1.0",
  "seq": 0,
  "host": {"host_id": "8f1c...", "boot_id": "2a3b...", "hostname": "worker-01", "agent_scope_version": "0.3.0"},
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

For an HTTPS endpoint (recommended), give the full URL and keep the key out of the command line, in a file or in the environment:

```bash
sudo shadowai-watch watch --mode ebpf \
  --dashboard-url https://dashboard.example.com/api/ingest/events/batch \
  --api-key-file /etc/shadowai-watch/api-key        # chmod 600, first line
```

`--dashboard-host HOST:PORT` is a shortcut for a plain-HTTP lab dashboard: the CLI builds `http://HOST:PORT/api/ingest/events/batch` for you. Events stream to the dashboard in batches, and the same envelopes still append to the local audit log.

```bash
sudo shadowai-watch watch --dashboard-host dashboard.example.com:8000
```

Sending an API key over plain `http://` to a host other than loopback prints a warning; `--insecure-http` acknowledges it. Passing a key with `--dashboard-api-key` / `--export-api-key` still works, but it is visible to other local users in the process list, so a warning is printed.

The exporter:

- **Batches** by default 50 events / 2 s (both configurable).
- **Retries** with exponential backoff on any non-2xx or network error.
- **Spools** to disk (`~/.shadowai_watch/export_spool.jsonl` by default) — spooled events survive restarts.
- **Authenticates** with an `Authorization: Bearer <token>` header, which is not forwarded if the server redirects to a different host, port or scheme.
- **Verifies TLS certificates** for `https://` endpoints (custom CA bundle via `--export-ca-bundle`). Plain `http://` is not encrypted; use it only on a trusted lab network.

The wire is the same JSON envelope written to the local audit log — no transformation. Implement an endpoint that conforms to [`docs/DASHBOARD_PROTOCOL.md`](docs/DASHBOARD_PROTOCOL.md) and any number of agents will stream into it.

### Configuration

State lives under `~/.shadowai_watch/` (`/root/.shadowai_watch/` when run with plain `sudo`):

```
~/.shadowai_watch/
├── audit.jsonl           # append-only local audit log (rotated to audit.jsonl.1 … .5)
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

CLI flags always override environment variables. The API key can also come from `--api-key-file`.

### Security & privacy

- **Audit log lives on the same machine as the agent.** If the machine is compromised, an attacker with root can rewrite it. Run unprivileged, the agent's own user can too. For durable evidence, ship events to a remote dashboard.
- **Dashboard transport defaults to plain HTTP.** `--dashboard-host HOST:PORT` builds an `http://` URL, and sending an API key over plain `http://` to a non-loopback host is only warned about, not refused (`--insecure-http` silences the warning). Events and the key then cross the network unencrypted. Use an `https://` endpoint (`--dashboard-url` / `--export-url`), and pass the key with `--api-key-file` or `SHADOWAI_WATCH_EXPORT_API_KEY` rather than on the command line. Refusing cleartext tokens by default is planned (see [TODO.md](TODO.md)).
- **No telemetry.** `shadowai-watch` never phones home. The only network egress is to endpoints you explicitly configure.
- **Payloads are metadata, not content.** File changes are logged by path, not content. Network events are logged by peer/host/port, not by payload. `shadowai-watch` does not intercept, decrypt, or exfiltrate LLM prompts, completions, or agent-side secrets.
- **Least-privilege by default.** Runs unprivileged out of the box as a visibility tool; root (eBPF) adds kernel-level capture and tamper-evidence for operators who need it.

## Documentation

- [Dashboard wire protocol](docs/DASHBOARD_PROTOCOL.md) — full envelope schema, transport, delivery semantics.
- [eBPF backend design](docs/EBPF_LIMITATION.md) — internals of the kernel-level probes.

## Building from source

For contributors. Install from a clone with `pip install .` (or `pip install -e .`). The build pipeline is driven by `make`:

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

This package is distributed under the Apache 2.0 license. All dependencies have their own license. Portions of code have been generated using an AI Assistant.
