# Server fix: accept the `file_accessed` event type

**Audience:** the developer maintaining the ingest server at
`172.31.13.7:8000` (the dashboard/SIEM that receives shadowai-watch events).

**Estimated effort:** ~10 minutes, one model addition + one line in a union.

---

## Symptom

The shadowai-watch client logs, on a loop:

```
shadowai_watch.export.worker WARNING: Export failed: HTTP Error 422: Unprocessable Content
```

## Root cause

The client is now running with the **eBPF backend** (`--mode ebpf`), which
emits a `file_accessed` event on every file **read** (`open()` for reading).
Earlier polling-only runs never produced this event type, so the server was
never exercised with it.

The server's ingest model is a **discriminated union keyed on
`event.event_type`**, and its list of allowed tags does not include
`file_accessed`. When a batch contains even one `file_accessed` event, the
server rejects the **entire batch** with HTTP 422:

```json
{"detail":[{"type":"union_tag_invalid",
  "loc":["body","events",0,"event"],
  "msg":"Input tag 'file_accessed' found using 'event_type' does not match any
         of the expected tags: 'agent_discovered', 'agent_exited',
         'command_executed', 'file_modified', 'network_connection'"}]}
```

All other event types (`agent_discovered`, `command_executed`,
`network_connection`, `file_modified`, `agent_exited`) are accepted (HTTP
207). Only `file_accessed` is missing.

> Note: `file_accessed` is already part of the wire contract — see
> `docs/DASHBOARD_PROTOCOL.md` §5.3a. The server is simply behind the spec.

## What a `file_accessed` event looks like on the wire

It is structurally **identical to `file_modified`** — same fields, same types.
The only differences are the `event_type` tag and that `operation` is always
`open_read`.

```json
{
  "schema_version": "1.0",
  "seq": 3,
  "host": {
    "host_id": "ec22b622b48ce6c51db5ccd25c9faaae",
    "boot_id": "a24e9f40-f13d-439e-90d9-89439df4f385",
    "hostname": "ip-172-31-86-226",
    "agent_scope_version": "0.2.0"
  },
  "session_id": "c9ad5a22-9302-4ba1-aea2-80c3e2ebf6fb",
  "agent_session_id": "e8713a45-a7f7-5c0c-b801-335463d3c143",
  "event": {
    "timestamp": "2026-07-06T16:08:00.403+00:00",
    "event_type": "file_accessed",
    "agent_pid": 1232026,
    "agent_start_time": 848642734,
    "path": "/home/ubuntu/.claude",
    "operation": "open_read",
    "process_pid": 1232026,
    "agent_uid": 1000,
    "process_tree_depth": 0
  }
}
```

### `event` field contract for `file_accessed`

| Field | Type | Notes |
|---|---|---|
| `timestamp` | string (ISO-8601, tz-aware) | required |
| `event_type` | string | required, literal `"file_accessed"` |
| `agent_pid` | integer | required |
| `agent_start_time` | integer | required |
| `path` | string | required — the file that was read |
| `operation` | string | required — always `"open_read"` for this type |
| `process_pid` | integer | optional — PID that performed the read (eBPF path) |
| `agent_uid` | integer | optional |
| `process_tree_depth` | integer | optional — 0 = agent root, >0 = descendant |

These are the same fields the server already accepts for `file_modified`
(where `operation` is one of `create`, `modify`, `close_write`, `moved_from`,
`moved_to`, `delete`, `open_write`, `unlink`, `rename`, `mkdir`). **Reuse the
existing file-event model; only the tag value changes.**

---

## The fix (FastAPI / Pydantic v2 — the most likely stack, given the error format)

The `"type":"union_tag_invalid"` error is emitted by Pydantic v2's
discriminated unions. Adjust to your actual code; the shape is what matters.

### Step 1 — add the model (reuse the file-modified shape)

```python
from typing import Literal, Optional
from pydantic import BaseModel

class FileAccessedEvent(BaseModel):
    event_type: Literal["file_accessed"]
    timestamp: str
    agent_pid: int
    agent_start_time: int
    path: str
    operation: str                       # always "open_read"
    process_pid: Optional[int] = None
    agent_uid: Optional[int] = None
    process_tree_depth: Optional[int] = None
```

If you already have a `FileModifiedEvent`, the simplest correct change is to
subclass or copy it and only override `event_type`:

```python
class FileAccessedEvent(FileModifiedEvent):
    event_type: Literal["file_accessed"]
```

### Step 2 — add it to the discriminated union

Find the union discriminated on `event_type` (this is what raised the 422) and
add the new member:

```python
from typing import Annotated, Union
from pydantic import Field

Event = Annotated[
    Union[
        AgentDiscoveredEvent,
        CommandExecutedEvent,
        FileModifiedEvent,
        FileAccessedEvent,        # <-- ADD THIS
        NetworkConnectionEvent,
        AgentExitedEvent,
    ],
    Field(discriminator="event_type"),
]
```

### Step 3 — persistence

If events are stored in a table with an `event_type` enum/CHECK constraint or
a per-type handler switch, add `file_accessed` there too. Treat it exactly like
`file_modified` but semantically as a **read** (no mutation).

### Step 4 — verify

Re-POST the sample batch below to the batch endpoint. Expect **HTTP 207** with
`"status":"success"` for the event (not 422):

```bash
curl -sS -w '\nHTTP %{http_code}\n' \
  -X POST http://172.31.13.7:8000/api/ingest/events/batch \
  -H "Content-Type: application/json" \
  -d '{
    "batch_id": "00000000-0000-0000-0000-000000000000",
    "batch_size": 1,
    "events": [{
      "schema_version": "1.0",
      "seq": 1,
      "host": {"host_id":"h","boot_id":"b","hostname":"hn","agent_scope_version":"0.2.0"},
      "session_id": "11111111-1111-1111-1111-111111111111",
      "agent_session_id": "22222222-2222-2222-2222-222222222222",
      "event": {
        "timestamp": "2026-07-07T07:00:00+00:00",
        "event_type": "file_accessed",
        "agent_pid": 1000,
        "agent_start_time": 500000,
        "path": "/home/alice/project/secrets.env",
        "operation": "open_read",
        "process_pid": 1001,
        "agent_uid": 1000,
        "process_tree_depth": 1
      }
    }]
  }'
```

---

## Recommended hardening (optional but strongly advised)

Right now **one unknown event type fails the whole batch**, and the client
spools and retries that batch forever — so a single new event type the server
hasn't learned yet can wedge the entire pipeline. Make ingest resilient to
this so future event-type additions degrade gracefully instead of blocking:

- **Per-event validation, not all-or-nothing.** The batch endpoint already
  returns a per-event `results` array — good. Ensure a single invalid event
  is recorded as a failed *result* while the rest of the batch still persists
  and the response stays 2xx (the 207 you already return). Do **not** let one
  bad event turn into a top-level 422 for the whole request.
- **Tolerate unknown `event_type` values.** Consider a catch-all/`extra=allow`
  fallback model so an event type the server doesn't recognize is stored raw
  (or logged and skipped) rather than 422'd. This future-proofs the server
  against the next event type the agent adds.

## Why fix the server rather than the client

`file_accessed` (read visibility) is a core benefit of the eBPF backend —
seeing which files an agent **reads** (source, credentials, configs), not just
what it writes. Dropping it client-side would discard exactly the signal the
kernel-level upgrade was built to provide. The correct fix is to teach the
server the event type it is already contractually expected to accept.
