# shadowai_watch → Dashboard Wire Protocol

This document is the contract between `shadowai_watch` (the producer) and the
unified dashboard (the consumer). It describes the HTTP transport, the JSON
envelope schema, delivery semantics, and per-event-type payloads. Implement an
ingest endpoint that conforms to this spec and any number of `shadowai_watch`
instances will stream events into it.

Version: matches the `schema_version` field in every envelope. Current value:
`"1.0"`. This document describes `schema_version: "1.0"`.

> **Local file ↔ wire parity.** The agent's local audit log
> (`~/.shadowai_watch/audit.jsonl` by default, configurable via `--log-file`)
> stores **the same envelope JSON, one per line**, that the dashboard
> receives over HTTP. `seq` is monotonic across both consumers, so a stored
> line and the wire delivery of the same event share identical
> `(session_id, seq)`. This means `shadowai-watch export-replay --url ...`
> simply uploads the file unmodified (with `replayed: true` added) — no
> reshaping required.

---

## 1. Transport

- **Protocol.** HTTPS POST (HTTP also accepted for dev/loopback).
- **Endpoint.** Single URL, configured on the agent side via
  `shadowai-watch watch --dashboard-url <URL>`. There is one URL per dashboard.
- **Batching.** Multiple events per request. Default batch size 50, default
  batch interval 2 s. Both are configurable on the agent side via
  `--export-batch-size`. Treat the batch boundary as a delivery unit — the
  agent retries the whole batch on failure.
- **Headers.**
  - `Content-Type: application/json`
  - `User-Agent: shadowai-watch/<version>`
  - `Authorization: Bearer <token>` (only if `--dashboard-api-key` is set or
    `SHADOWAI_WATCH_EXPORT_API_KEY` env var is exported).
- **TLS.** The agent enforces certificate validation by default and accepts a
  custom CA bundle via `--export-ca-bundle`. Verification can be disabled with
  `--dashboard-no-tls-verify` for development only.

### Response contract

- **2xx (200, 201, 202).** Batch accepted. Agent advances to the next batch.
- **Any non-2xx, network error, or timeout.** Agent marks the batch as failed,
  spools the events to disk, and retries with exponential backoff
  (`min(2^(failures-2), 60s)`). Spooled events survive restarts.

The dashboard SHOULD respond as quickly as it can after persisting the batch
(or queueing it durably for persistence) — slow responses block agent batches.

### Validate per event; never reject a whole batch for one event

Because the agent spools and retries a failed batch indefinitely, a receiver
that answers a whole batch with 4xx because **one** event fails validation
wedges the pipeline: every later batch queues behind it. This has happened in
practice. A receiver whose discriminated union on `event.event_type` lacked
`file_accessed` (§5.3a) answered every batch from an eBPF-mode agent with
`422 union_tag_invalid`, and no event was ingested until the server learned
the type.

Receivers SHOULD therefore:

- **Validate per event.** Record an invalid event as a failed entry in a
  per-event result list and still persist the rest of the batch. Keep the
  response 2xx (207 Multi-Status works well) rather than a top-level 422.
- **Tolerate unknown `event_type` values.** Store them raw (or log and skip
  them) with a catch-all model instead of rejecting them. This keeps an older
  receiver working when a newer agent adds an event type (§8).
- **Ignore unknown fields** inside known event types (§8).

---

## 2. Request body

```json
{
  "batch_id": "0d6e1b6a-9c5a-4d2b-9bba-6d4f5a8e7d2c",
  "batch_size": 3,
  "events": [
    { /* envelope #1 */ },
    { /* envelope #2 */ },
    { /* envelope #3 */ }
  ]
}
```

- `batch_id` is a fresh UUID per HTTP request. Use it for log correlation.
- `batch_size == len(events)`.
- Each entry in `events` is a self-contained **envelope** (Section 3).

---

## 3. Envelope schema

Every event is wrapped in this envelope:

```json
{
  "schema_version": "1.0",
  "seq": 17,
  "host": {
    "host_id": "8f1c4f0e9e7d4c0b9a83b5f2e1d4c8a7",
    "boot_id": "2a3b4c5d-6e7f-8a9b-0c1d-2e3f4a5b6c7d",
    "hostname": "worker-01.prod.example.com",
    "agent_scope_version": "0.3.0"
  },
  "session_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "agent_session_id": "550e8400-e29b-41d4-a716-446655440000",
  "event": {
    "timestamp": "2026-06-30T10:42:00.123+00:00",
    "event_type": "command_executed",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "...": "event-type-specific fields"
  }
}
```

### Field reference

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Protocol version. `"1.0"` today. Bump in the dashboard's version-routing if introduced. |
| `seq` | integer | Monotonic counter, starts at 0, increments per envelope **within one shadowai_watch run**. Combined with `session_id` it uniquely identifies an event. |
| `host.host_id` | string | **Stable machine identifier.** Read from `/etc/machine-id` on Linux. Use this as the primary partition key when displaying per-machine sessions. |
| `host.boot_id` | string | UUID that changes on every reboot. Use to detect machine reboots without losing host identity. |
| `host.hostname` | string | `socket.gethostname()`. Display-only; not stable across renames. |
| `host.agent_scope_version` | string | Version of the producer that emitted the event. |
| `session_id` | string (UUID) | **New per shadowai_watch process invocation.** Use to separate concurrent or successive runs on the same host. |
| `agent_session_id` | string (UUID) | Deterministic UUID derived from `(agent_pid, agent_start_time)` within the session. Use to follow a single monitored AI agent across all of its events. |
| `event.timestamp` | string | ISO 8601, UTC, millisecond precision (`2026-06-30T10:42:00.123+00:00`). |
| `event.event_type` | string | One of: `agent_discovered`, `command_executed`, `file_modified`, `file_accessed`, `network_connection`, `agent_exited`. |
| `event.agent_pid` | integer | Linux PID of the discovered AI-agent root process. |
| `event.agent_start_time` | integer | `/proc/<pid>/stat` field 22 (clock ticks since boot). Combined with `agent_pid` uniquely identifies a process across PID reuse. |
| `event.*` | (varies) | Event-type-specific fields. See Section 5. |

Optional fields the dashboard may see:

| Field | Where | Meaning |
|---|---|---|
| `replayed` | top level | `true` if the envelope came from `shadowai-watch export-replay` rather than a live `watch` session. Treat the same; dedupe applies. |

---

## 4. Identity and per-machine separation

The dashboard's job is to show many machines' streams in one UI. Use:

- **`host.host_id`** as the primary partition key. Stable across reboots and
  shadowai_watch upgrades; changes only if the OS is reinstalled.
- **`host.hostname`** for display (tooltip, row label). It is NOT stable —
  hostnames get renamed.
- **`session_id`** to separate consecutive runs on the same host. A given host
  may have many sessions over time (one per `shadowai-watch watch` invocation).
- **`agent_session_id`** within a session, to follow a single monitored agent
  (e.g. one `claude-code` process and all its commands/files/network events)
  from `agent_discovered` to `agent_exited`.

Recommended index for an ingest store:

```
PRIMARY KEY (host_id, session_id, seq)
INDEX     (host_id, agent_session_id, event.timestamp)
INDEX     (event.event_type, event.timestamp)
```

---

## 5. Per-event-type payloads

All five event types share the envelope above. The `event` object always
contains `timestamp`, `event_type`, `agent_pid`, `agent_start_time`. Below are
the additional fields per type. Fields not listed are absent.

### 5.1 `agent_discovered`

Fired once when shadowai_watch first sees an AI agent process connect to a known
LLM endpoint.

| Field | Type | Description |
|---|---|---|
| `agent_cmdline` | array<string> | `/proc/<pid>/cmdline` split, e.g. `["python", "-m", "myagent"]`. |
| `agent_exe` | string | Resolved `/proc/<pid>/exe`. |
| `agent_cwd` | string | Working directory at discovery time. |
| `agent_uid` | integer | Process owner UID. |
| `llm_provider` | string | Vendor key, e.g. `"openai"`, `"anthropic"`, `"ollama"`. |
| `llm_domain` | string | For remote vendors, the domain matched, e.g. `"api.openai.com"`. For local runtimes, a synthetic descriptor of the form `"local:<vendor>:<ip>:<port>"`, e.g. `"local:ollama:127.0.0.1:11434"`. |
| `llm_runtime` | string | `"remote"` when the agent connected to a public provider endpoint; `"local"` when it connected to a locally-hosted runtime (Ollama, LM Studio, llama.cpp server, vLLM, …) on `127.0.0.1` or `::1`. Dashboards can use this to render on-host inference distinctly from external API traffic. |

### 5.2 `command_executed`

A child process spawned under the tracked agent.

| Field | Type | Description |
|---|---|---|
| `process_pid` | integer | Child PID. |
| `process_ppid` | integer | Parent PID. |
| `process_cmdline` | array<string> | Argv. |
| `process_exe` | string | Resolved exe path. |
| `process_cwd` | string | Working directory. |
| `agent_uid` | integer | Owner UID. |
| `process_tree_depth` | integer | Depth from the agent root (1 = direct child). |

### 5.3 `file_modified`

Filesystem write, create, delete, or rename by any process in the tracked
agent tree. Emitted by the eBPF `openat`/`unlinkat`/`renameat`/`mkdirat` probe
(for any path the tracked PIDs touch, including outside the CWD subtree) when
that probe is running, or otherwise by inotify (for paths inside the watched
CWD subtree). When the eBPF file probe is active it is the sole source of
`file_modified` — the redundant inotify copy is suppressed — so every
`file_modified` carries `process_pid`. Only polling-only runs (no eBPF file
probe) emit inotify-sourced `file_modified` without a `process_pid`.

| Field | Type | Description |
|---|---|---|
| `path` | string | Absolute path of the affected file. |
| `operation` | string | One of `create`, `modify`, `close_write`, `moved_from`, `moved_to`, `delete`, `open_write`, `unlink`, `rename`, `mkdir`. Legacy: `CREATE`, `OPEN`, `MODIFY`, `CLOSE`, `DELETE` from older builds. |
| `process_pid` | integer | PID that performed the operation. Present on all eBPF-sourced events; absent only on inotify-sourced events (polling-only runs). Attribute by this field's presence, not by event type. |
| `agent_uid` | integer | Owner UID. |
| `process_tree_depth` | integer | Depth from the agent root (eBPF path only; absent for inotify). |

### 5.3a `file_accessed`

File **read** (open with read-only flags) by any process in the tracked
agent tree. Emitted only by the eBPF file probe; not produced by inotify.
High-volume system paths (Python stdlib, `/proc`, `/sys`, `/dev/urandom`,
`.pyc`, `.so`) are filtered out of this event stream.

| Field | Type | Description |
|---|---|---|
| `path` | string | Absolute path of the file that was opened. |
| `operation` | string | Always `open_read`. |
| `process_pid` | integer | PID that opened the file. |
| `agent_uid` | integer | Owner UID. |
| `process_tree_depth` | integer | Depth from the agent root. |

### 5.4 `network_connection`

Outbound TCP connection observed from the agent or one of its children.
Emitted by `/proc/net/tcp` polling (only for `ESTABLISHED` sockets that
were live at scan time) and by the eBPF connect probe (for every
outbound `connect()` from a tracked PID, including sub-poll flows to
localhost, RFC1918 destinations, and any port).

| Field | Type | Description |
|---|---|---|
| `process_pid` | integer | PID that opened the connection. |
| `remote_ip` | string | Destination IP. |
| `remote_port` | integer | Destination port. |
| `remote_hostname` | string | DNS hostname if known (equal to `remote_ip` for eBPF-sourced events). |
| `local_port` | integer | Source port. Absent on eBPF-sourced events. |
| `state` | string | `ESTABLISHED` for polled events, `SYN_SENT` for eBPF events (fired at `connect()` return). |
| `source` | string | Absent (polling) or `"ebpf"` (kernel probe). |
| `agent_uid` | integer | Owner UID. |
| `process_tree_depth` | integer | Depth from the agent root. |

### 5.5 `agent_exited`

Fired after the agent process and its children have all exited (post grace
period).

| Field | Type | Description |
|---|---|---|
| `duration_seconds` | float | Seconds from discovery to exit. |
| `total_events` | integer | Cumulative event count emitted by this shadowai_watch run at the moment of exit (NOT the agent's per-agent count). |

---

## 5A. Heartbeat endpoint

In addition to the event ingest endpoints, the exporter posts a periodic
liveness signal:

- **Endpoint.** `POST <base>/api/ingest/heartbeat`, derived by replacing the
  event-ingest suffix (`/api/ingest/events/batch` or `/api/ingest/events`) in
  the configured export URL. A custom `--dashboard-url` that doesn't match
  either suffix disables the heartbeat with an info log line.
- **Cadence.** Every `--heartbeat-interval` seconds (default 30 s;
  configurable via `SHADOWAI_WATCH_HEARTBEAT_INTERVAL` or the flag). 0
  disables. The dashboard should treat a machine as disconnected after
  ~2× the interval with no heartbeat received.
- **Request body.**
  ```json
  {"host_id": "8f1c4f0e9e7d4c0b9a83b5f2e1d4c8a7"}
  ```
  `host_id` is the same stable machine identifier used in envelopes
  (`host.host_id`).
- **Headers.** Same as the batch endpoint (`Content-Type: application/json`,
  `User-Agent: shadowai-watch/<version>`, optional `Authorization: Bearer`).
- **Response.** `200 OK` on success; non-2xx logs a warning client-side but
  does NOT spool, does NOT retry, does NOT trigger the batch backoff, and
  does NOT count toward the exporter's failed-events metric. Heartbeats are
  best-effort — the next tick will send a fresh one.

## 6. Delivery semantics

- **At-least-once.** A transient HTTP failure causes the batch to be retried.
  The dashboard MUST deduplicate on `(session_id, seq)`.
- **Ordering.** `seq` is monotonic within a session, but the dashboard MUST
  NOT assume strict ordering across batches — retries after later batches
  succeed can deliver earlier `seq` values out of order.
- **Replay.** `shadowai-watch export-replay --url <URL>` ships the entire local
  audit log back to the dashboard. Envelopes will arrive with
  `replayed: true`. Dedupe on `(session_id, seq)` makes replays idempotent.

---

## 7. Worked examples

### `agent_discovered`

```json
{
  "schema_version": "1.0",
  "seq": 0,
  "host": {
    "host_id": "8f1c4f0e9e7d4c0b9a83b5f2e1d4c8a7",
    "boot_id": "2a3b4c5d-6e7f-8a9b-0c1d-2e3f4a5b6c7d",
    "hostname": "worker-01",
    "agent_scope_version": "0.3.0"
  },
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

### `command_executed`

```json
{
  "schema_version": "1.0",
  "seq": 1,
  "host": { "host_id": "8f1c4f0e...", "boot_id": "...", "hostname": "worker-01", "agent_scope_version": "0.3.0" },
  "session_id": "f47ac10b-...",
  "agent_session_id": "550e8400-...",
  "event": {
    "timestamp": "2026-06-30T10:42:03.250+00:00",
    "event_type": "command_executed",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "process_pid": 1290,
    "process_ppid": 1234,
    "process_cmdline": ["ls", "-la"],
    "process_exe": "/usr/bin/ls",
    "process_cwd": "/home/alice/project",
    "agent_uid": 1000,
    "process_tree_depth": 1
  }
}
```

### `file_modified`

```json
{
  "schema_version": "1.0",
  "seq": 2,
  "host": { "host_id": "8f1c4f0e...", "boot_id": "...", "hostname": "worker-01", "agent_scope_version": "0.3.0" },
  "session_id": "f47ac10b-...",
  "agent_session_id": "550e8400-...",
  "event": {
    "timestamp": "2026-06-30T10:42:03.500+00:00",
    "event_type": "file_modified",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "path": "/home/alice/project/output.txt",
    "operation": "CREATE",
    "agent_uid": 1000
  }
}
```

### `network_connection`

```json
{
  "schema_version": "1.0",
  "seq": 3,
  "host": { "host_id": "8f1c4f0e...", "boot_id": "...", "hostname": "worker-01", "agent_scope_version": "0.3.0" },
  "session_id": "f47ac10b-...",
  "agent_session_id": "550e8400-...",
  "event": {
    "timestamp": "2026-06-30T10:42:04.010+00:00",
    "event_type": "network_connection",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "process_pid": 1234,
    "remote_ip": "104.18.6.192",
    "remote_port": 443,
    "remote_hostname": "api.openai.com",
    "local_port": 51234,
    "state": "ESTABLISHED",
    "agent_uid": 1000,
    "process_tree_depth": 0
  }
}
```

### `agent_exited`

```json
{
  "schema_version": "1.0",
  "seq": 47,
  "host": { "host_id": "8f1c4f0e...", "boot_id": "...", "hostname": "worker-01", "agent_scope_version": "0.3.0" },
  "session_id": "f47ac10b-...",
  "agent_session_id": "550e8400-...",
  "event": {
    "timestamp": "2026-06-30T10:55:13.880+00:00",
    "event_type": "agent_exited",
    "agent_pid": 1234,
    "agent_start_time": 50000,
    "duration_seconds": 793.9,
    "total_events": 47
  }
}
```

---

## 8. Versioning policy

- `schema_version` is a string that lets the dashboard route old/new envelopes
  to the right parser. Major changes will bump it.
- Adding new optional fields to `event.*` is NOT a version bump — the
  dashboard should ignore unknown fields.
- Adding new event types IS a version bump.
- Removing fields IS a version bump.
