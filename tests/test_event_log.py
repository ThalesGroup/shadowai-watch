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
