# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import tempfile
from pathlib import Path

from shadowai_watch.audit.event_log import EventLog
from shadowai_watch.audit.dedup import EventDeduplicator
from shadowai_watch.models import AuditEvent, EventType


def _make_event(**kwargs) -> AuditEvent:
    defaults = {
        "timestamp": AuditEvent.now(),
        "event_type": EventType.COMMAND_EXECUTED,
        "agent_pid": 1234,
        "agent_start_time": 99999,
        "data": {"process_pid": 1235, "process_cmdline": ["ls", "-la"]},
    }
    defaults.update(kwargs)
    return AuditEvent(**defaults)


class TestEventLog:
    def test_write_and_read(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test.jsonl"
            elog = EventLog(log_path)
            elog.open()

            event = _make_event()
            assert elog.write(event)

            elog.close()

            with open(log_path) as f:
                lines = f.readlines()
            assert len(lines) == 1
            parsed = json.loads(lines[0])
            # Lines are full envelopes (same shape as dashboard wire).
            assert parsed["schema_version"] == "1.0"
            assert "seq" in parsed
            assert "host" in parsed and "host_id" in parsed["host"]
            assert "session_id" in parsed
            assert parsed["event"]["event_type"] == "command_executed"
            assert parsed["event"]["agent_pid"] == 1234

    def test_dedup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test.jsonl"
            elog = EventLog(log_path)
            elog.open()

            event = _make_event()
            assert elog.write(event)
            assert not elog.write(event)  # duplicate

            elog.close()

            with open(log_path) as f:
                lines = f.readlines()
            assert len(lines) == 1


class TestEventDeduplicator:
    def test_first_event_not_duplicate(self):
        dedup = EventDeduplicator()
        event = _make_event()
        assert not dedup.is_duplicate(event)

    def test_same_event_is_duplicate(self):
        dedup = EventDeduplicator()
        event = _make_event()
        dedup.is_duplicate(event)
        assert dedup.is_duplicate(event)

    def test_different_events_not_duplicate(self):
        dedup = EventDeduplicator()
        e1 = _make_event(data={"process_pid": 1, "process_cmdline": ["a"]})
        e2 = _make_event(data={"process_pid": 2, "process_cmdline": ["b"]})
        assert not dedup.is_duplicate(e1)
        assert not dedup.is_duplicate(e2)

    def test_lru_eviction(self):
        dedup = EventDeduplicator(max_entries=2)
        e1 = _make_event(data={"process_pid": 1, "process_cmdline": ["a"]})
        e2 = _make_event(data={"process_pid": 2, "process_cmdline": ["b"]})
        e3 = _make_event(data={"process_pid": 3, "process_cmdline": ["c"]})

        dedup.is_duplicate(e1)
        dedup.is_duplicate(e2)
        dedup.is_duplicate(e3)  # evicts e1

        assert not dedup.is_duplicate(e1)  # e1 was evicted, so not duplicate

    def test_file_modified_same_second_dedup(self):
        dedup = EventDeduplicator()
        e1 = _make_event(
            event_type=EventType.FILE_MODIFIED,
            timestamp="2026-07-02T12:00:00.100Z",
            data={"path": "/tmp/x", "operation": "modify"},
        )
        e2 = _make_event(
            event_type=EventType.FILE_MODIFIED,
            timestamp="2026-07-02T12:00:00.900Z",  # same second → dup
            data={"path": "/tmp/x", "operation": "modify"},
        )
        e3 = _make_event(
            event_type=EventType.FILE_MODIFIED,
            timestamp="2026-07-02T12:00:01.000Z",  # next second → not dup
            data={"path": "/tmp/x", "operation": "modify"},
        )
        assert not dedup.is_duplicate(e1)
        assert dedup.is_duplicate(e2)
        assert not dedup.is_duplicate(e3)

    def test_file_modified_different_path_or_op(self):
        dedup = EventDeduplicator()
        base_ts = "2026-07-02T12:00:00.000Z"
        e1 = _make_event(
            event_type=EventType.FILE_MODIFIED, timestamp=base_ts,
            data={"path": "/tmp/x", "operation": "modify"},
        )
        e_other_path = _make_event(
            event_type=EventType.FILE_MODIFIED, timestamp=base_ts,
            data={"path": "/tmp/y", "operation": "modify"},
        )
        e_other_op = _make_event(
            event_type=EventType.FILE_MODIFIED, timestamp=base_ts,
            data={"path": "/tmp/x", "operation": "delete"},
        )
        assert not dedup.is_duplicate(e1)
        assert not dedup.is_duplicate(e_other_path)
        assert not dedup.is_duplicate(e_other_op)

    def test_network_connection_dedup_key(self):
        dedup = EventDeduplicator()
        e1 = _make_event(
            event_type=EventType.NETWORK_CONNECTION,
            agent_pid=1234,
            data={"process_pid": 999, "remote_ip": "1.2.3.4", "remote_port": 443},
        )
        # Changing process_pid must NOT break dedup — it's not part of the key
        e_same_conn_other_child = _make_event(
            event_type=EventType.NETWORK_CONNECTION,
            agent_pid=1234,
            data={"process_pid": 1000, "remote_ip": "1.2.3.4", "remote_port": 443},
        )
        # Changing port breaks dedup
        e_other_port = _make_event(
            event_type=EventType.NETWORK_CONNECTION,
            agent_pid=1234,
            data={"process_pid": 999, "remote_ip": "1.2.3.4", "remote_port": 8443},
        )
        # Changing agent_pid breaks dedup
        e_other_agent = _make_event(
            event_type=EventType.NETWORK_CONNECTION,
            agent_pid=5678,
            data={"process_pid": 999, "remote_ip": "1.2.3.4", "remote_port": 443},
        )

        assert not dedup.is_duplicate(e1)
        assert dedup.is_duplicate(e_same_conn_other_child)
        assert not dedup.is_duplicate(e_other_port)
        assert not dedup.is_duplicate(e_other_agent)

    def test_agent_discovered_identity_dedup(self):
        dedup = EventDeduplicator()
        e1 = _make_event(
            event_type=EventType.AGENT_DISCOVERED,
            agent_pid=1234, agent_start_time=99999,
            data={"llm_provider": "openai"},
        )
        # Same identity, different data → still dup
        e_same_identity = _make_event(
            event_type=EventType.AGENT_DISCOVERED,
            agent_pid=1234, agent_start_time=99999,
            data={"llm_provider": "anthropic"},
        )
        # Different start_time → not dup (PID reuse case)
        e_reused_pid = _make_event(
            event_type=EventType.AGENT_DISCOVERED,
            agent_pid=1234, agent_start_time=100000,
            data={"llm_provider": "openai"},
        )
        assert not dedup.is_duplicate(e1)
        assert dedup.is_duplicate(e_same_identity)
        assert not dedup.is_duplicate(e_reused_pid)

    def test_fallback_branch_full_timestamp(self):
        # AGENT_EXITED (and any other unmapped type) falls back to
        # (event_type, timestamp) at full precision.
        dedup = EventDeduplicator()
        ts = "2026-07-02T12:00:00.100Z"
        e1 = _make_event(event_type=EventType.AGENT_EXITED, timestamp=ts, data={"duration_seconds": 5})
        e_same = _make_event(event_type=EventType.AGENT_EXITED, timestamp=ts, data={"duration_seconds": 999})
        # Millisecond difference is enough to escape dedup on the fallback
        e_ms_off = _make_event(event_type=EventType.AGENT_EXITED, timestamp="2026-07-02T12:00:00.101Z", data={})
        assert not dedup.is_duplicate(e1)
        assert dedup.is_duplicate(e_same)
        assert not dedup.is_duplicate(e_ms_off)
